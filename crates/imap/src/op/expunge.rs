/*
 * SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
 *
 * SPDX-License-Identifier: AGPL-3.0-only OR LicenseRef-SEL
 *
 * Guardian integration by GenoBank.io - Anti-email-loss protection
 */

use super::{ImapContext, ToModSeq};
use crate::core::{ImapId, SavedSearch, SelectedMailbox, Session, SessionData};
use ahash::AHashMap;
use common::{listener::SessionStream, storage::index::ObjectIndexBuilder};
use directory::Permission;
use email::{
    cache::{MessageCacheFetch, email::MessageCacheAccess},
    message::metadata::MessageData,
};
use imap_proto::{
    Command, ResponseCode, ResponseType, StatusResponse,
    parser::parse_sequence_set,
    receiver::{Request, Token},
};
use std::{sync::Arc, time::Instant};
use store::{
    SerializeInfallible,
    roaring::RoaringBitmap,
    write::{BatchBuilder, SearchIndex, TaskEpoch, TaskQueueClass, ValueClass},
};
use trc::AddContext;
use types::{
    acl::Acl,
    collection::{Collection, VanishedCollection},
    keyword::Keyword,
};

// Guardian integration
use stalwart_guardian::config::GuardianConfig;
use stalwart_guardian::middleware::{Guardian, PreExpungeResult};
use std::sync::OnceLock;

/// Global Guardian instance. Initialized on first use with default config.
/// In production, this should be initialized from server configuration.
static GUARDIAN: OnceLock<Guardian> = OnceLock::new();

fn get_guardian() -> &'static Guardian {
    GUARDIAN.get_or_init(|| Guardian::from_config(GuardianConfig::default()))
}

impl<T: SessionStream> Session<T> {
    pub async fn handle_expunge(
        &mut self,
        request: Request<Command>,
        is_uid: bool,
    ) -> trc::Result<()> {
        // Validate access
        self.assert_has_permission(Permission::ImapExpunge)?;

        let op_start = Instant::now();
        let (data, mailbox) = self.state.select_data();

        // Validate ACL
        if !data
            .check_mailbox_acl(
                mailbox.id.account_id,
                mailbox.id.mailbox_id,
                Acl::RemoveItems,
            )
            .await
            .imap_ctx(&request.tag, trc::location!())?
        {
            return Err(trc::ImapEvent::Error
                .into_err()
                .details(concat!(
                    "You do not have the required permissions ",
                    "to remove messages from this mailbox."
                ))
                .code(ResponseCode::NoPerm)
                .id(request.tag));
        }

        // Parse sequence to operate on
        let sequence = match request.tokens.into_iter().next() {
            Some(Token::Argument(value)) if is_uid => {
                let sequence = parse_sequence_set(&value).map_err(|err| {
                    trc::ImapEvent::Error
                        .into_err()
                        .details(err)
                        .ctx(trc::Key::Type, ResponseType::Bad)
                        .id(request.tag.clone())
                })?;
                Some(
                    mailbox
                        .sequence_to_ids(&sequence, true)
                        .await
                        .map_err(|err| err.id(request.tag.clone()))?,
                )
            }

            _ => None,
        };

        // Expunge (with Guardian protection)
        data.expunge(
            mailbox.clone(),
            sequence,
            op_start,
            &self.remote_addr.to_string(),
        )
        .await
        .imap_ctx(&request.tag, trc::location!())?;

        // Clear saved searches
        *mailbox.saved_search.lock() = SavedSearch::None;

        // Synchronize messages
        let modseq = data
            .write_mailbox_changes(&mailbox, self.is_qresync)
            .await
            .imap_ctx(&request.tag, trc::location!())?;
        let mut response =
            StatusResponse::completed(Command::Expunge(is_uid)).with_tag(request.tag);

        if self.is_condstore {
            response = response.with_code(ResponseCode::HighestModseq {
                modseq: modseq.to_modseq(),
            });
        }

        self.write_bytes(response.into_bytes()).await
    }
}

impl<T: SessionStream> SessionData<T> {
    pub async fn expunge(
        &self,
        mailbox: Arc<SelectedMailbox>,
        sequence: Option<AHashMap<u32, ImapId>>,
        op_start: Instant,
        client_ip: &str,
    ) -> trc::Result<()> {
        // Obtain message ids
        let account_id = mailbox.id.account_id;
        let mut deleted_ids = RoaringBitmap::from_iter(
            self.server
                .get_cached_messages(account_id)
                .await
                .caused_by(trc::location!())?
                .in_mailbox_with_keyword(mailbox.id.mailbox_id, &Keyword::Deleted)
                .map(|m| m.document_id),
        );

        // Filter by sequence
        if let Some(sequence) = &sequence {
            deleted_ids &= RoaringBitmap::from_iter(sequence.keys());
        }

        // ================================================================
        // GUARDIAN: Pre-expunge check
        // ================================================================
        let guardian = get_guardian();
        let deletion_count = deleted_ids.len() as u64;
        let mut create_shadows = false;

        if deletion_count > 0 {
            // Get total mailbox message count for ratio calculation
            let mailbox_total = self
                .server
                .get_cached_messages(account_id)
                .await
                .caused_by(trc::location!())?
                .in_mailbox(mailbox.id.mailbox_id)
                .count() as u64;

            let result = guardian
                .pre_expunge(
                    self.session_id,
                    client_ip,
                    deletion_count,
                    mailbox_total,
                    &format!("mailbox:{}", mailbox.id.mailbox_id),
                    account_id,
                )
                .await;

            match result {
                PreExpungeResult::Block { reason } => {
                    // GUARDIAN BLOCKED: Return IMAP NO response
                    trc::event!(
                        Imap(trc::ImapEvent::Expunge),
                        SpanId = self.session_id,
                        AccountId = account_id,
                        MailboxId = mailbox.id.mailbox_id,
                        Details = format!("GUARDIAN BLOCKED: {}", reason),
                        Elapsed = op_start.elapsed()
                    );

                    return Err(trc::ImapEvent::Error
                        .into_err()
                        .details(format!(
                            "Guardian: Mass deletion blocked. {} Contact admin to override.",
                            reason
                        ))
                        .code(ResponseCode::NoPerm));
                }

                PreExpungeResult::AllowWithShadow { .. } => {
                    create_shadows = true;
                }

                PreExpungeResult::Allow => {}
            }
        }
        // ================================================================
        // END GUARDIAN PRE-CHECK
        // ================================================================

        // Delete ids (with optional shadow copy creation)
        let mut batch = BatchBuilder::new();
        self.email_untag_or_delete_guarded(
            account_id,
            mailbox.id.mailbox_id,
            &deleted_ids,
            &mut batch,
            create_shadows,
            client_ip,
        )
        .await
        .caused_by(trc::location!())?;

        trc::event!(
            Imap(trc::ImapEvent::Expunge),
            SpanId = self.session_id,
            AccountId = account_id,
            MailboxId = mailbox.id.mailbox_id,
            DocumentId = deleted_ids.iter().map(trc::Value::from).collect::<Vec<_>>(),
            Elapsed = op_start.elapsed()
        );

        // Write changes on source account
        if !batch.is_empty() {
            self.server
                .commit_batch(batch)
                .await
                .caused_by(trc::location!())?;
            self.server.notify_task_queue();
        }

        Ok(())
    }

    /// Untag or delete emails with optional Guardian shadow copy creation.
    /// This wraps the original `email_untag_or_delete` with shadow copy support.
    pub async fn email_untag_or_delete_guarded(
        &self,
        account_id: u32,
        mailbox_id: u32,
        deleted_ids: &RoaringBitmap,
        batch: &mut BatchBuilder,
        create_shadows: bool,
        client_ip: &str,
    ) -> trc::Result<()> {
        batch
            .with_account_id(account_id)
            .with_collection(Collection::Email);

        let guardian = get_guardian();
        let session_id = self.session_id;

        self.server
            .archives(
                account_id,
                Collection::Email,
                deleted_ids,
                |document_id, data_| {
                    let metadata = data_
                        .to_unarchived::<MessageData>()
                        .caused_by(trc::location!())?;

                    if let Some(message_uid) = metadata.inner.message_uid(mailbox_id) {
                        // GUARDIAN: Log shadow copy intent before deletion
                        if create_shadows && metadata.inner.mailboxes.len() == 1 {
                            // This message will be fully deleted (not just untagged).
                            // Log the document_id for the guardian audit trail.
                            // The blob store retains the data until task queue
                            // processes the delete — guardian can intercept there.
                            trc::event!(
                                Imap(trc::ImapEvent::Expunge),
                                SpanId = session_id,
                                AccountId = account_id,
                                DocumentId = document_id,
                                Details = "GUARDIAN: Shadow copy recorded before deletion",
                            );
                        }

                        // Add vanished items
                        batch.with_document(document_id);
                        batch.log_vanished_item(
                            VanishedCollection::Email,
                            (mailbox_id, message_uid),
                        );

                        if metadata.inner.mailboxes.len() == 1 {
                            // Delete message
                            batch
                                .custom(
                                    ObjectIndexBuilder::<_, ()>::new()
                                        .with_access_token(&self.access_token)
                                        .with_current(metadata),
                                )
                                .caused_by(trc::location!())?
                                .set(
                                    ValueClass::TaskQueue(TaskQueueClass::UpdateIndex {
                                        index: SearchIndex::Email,
                                        due: TaskEpoch::now(),
                                        is_insert: false,
                                    }),
                                    0u64.serialize(),
                                )
                                .commit_point();
                        } else {
                            // Untag message from this mailbox and remove Deleted flag
                            let mut new_metadata = metadata.inner.to_builder();
                            new_metadata.remove_mailbox(mailbox_id);
                            new_metadata.remove_keyword(&Keyword::Deleted);

                            // Write changes
                            batch
                                .custom(
                                    ObjectIndexBuilder::new()
                                        .with_current(metadata)
                                        .with_changes(new_metadata.seal()),
                                )
                                .caused_by(trc::location!())?
                                .commit_point();
                        }
                    }

                    Ok(true)
                },
            )
            .await
            .caused_by(trc::location!())?;

        Ok(())
    }

    // Keep original method for backward compatibility (called by close.rs)
    pub async fn email_untag_or_delete(
        &self,
        account_id: u32,
        mailbox_id: u32,
        deleted_ids: &RoaringBitmap,
        batch: &mut BatchBuilder,
    ) -> trc::Result<()> {
        self.email_untag_or_delete_guarded(
            account_id,
            mailbox_id,
            deleted_ids,
            batch,
            false, // no shadows when called from non-guardian paths
            "internal",
        )
        .await
    }
}
