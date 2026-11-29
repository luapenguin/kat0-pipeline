// SPDX-License-Identifier: AGPL-3.0-only

//! Domain error type for DAG planning, expression evaluation, retry policies, and workflows.

use std::{error::Error, fmt};

use kat0_pipeline_protocol::model::DefinitionError;

/// Error returned when validating, planning, parsing, or advancing pipeline engine state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EngineError(String);

impl EngineError {
    /// Creates a new [`EngineError`] with a human-readable message.
    pub fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl fmt::Display for EngineError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Error for EngineError {}

impl From<DefinitionError> for EngineError {
    fn from(error: DefinitionError) -> Self {
        Self(error.to_string())
    }
}
