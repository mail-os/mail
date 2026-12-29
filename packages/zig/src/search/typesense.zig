//! Compatibility alias for `searchhq.zig`.
//!
//! Full-text message search now targets SearchHQ (`https://pool.searchhq.org`)
//! and self-hosted `zig-search` natively via `searchhq.zig`, while keeping
//! `TYPESENSE_*` env fallback for existing deployments.

const searchhq = @import("searchhq.zig");

pub const collection = searchhq.collection;
pub const message_schema = searchhq.message_schema;
pub const max_indexed_body = searchhq.max_indexed_body;
pub const BackendKind = searchhq.BackendKind;
pub const MessageId = searchhq.MessageId;
pub const MessageIds = searchhq.MessageIds;
pub const MessageHit = searchhq.MessageHit;

pub const enabled = searchhq.enabled;
pub const activeBackend = searchhq.activeBackend;
pub const docId = searchhq.docId;
pub const indexRawMessage = searchhq.indexRawMessage;
pub const deleteIndexedMessage = searchhq.deleteIndexedMessage;
pub const searchMessageIds = searchhq.searchMessageIds;
pub const searchDocs = searchhq.searchDocs;
pub const buildNativeFilter = searchhq.buildNativeFilter;
pub const buildTypesenseFilter = searchhq.buildTypesenseFilter;
