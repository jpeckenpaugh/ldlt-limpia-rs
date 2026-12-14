//! The unit of data that flows through a pipeline.

use crate::json::JsonValue;

/// A text with a stable identifier and insertion-ordered metadata.
///
/// `metadata` holds every input field other than the id and text, as ordered
/// key/value pairs. Using a `Vec` rather than a map keeps the original field
/// order through a read-process-write cycle.
#[derive(Clone, Debug, PartialEq)]
pub struct Document {
    pub id: String,
    pub text: String,
    pub metadata: Vec<(String, JsonValue)>,
}

impl Document {
    /// Create a new document.
    pub fn new(
        id: impl Into<String>,
        text: impl Into<String>,
        metadata: Vec<(String, JsonValue)>,
    ) -> Self {
        Document {
            id: id.into(),
            text: text.into(),
            metadata,
        }
    }

    /// Return a copy with replaced text and unchanged id/metadata.
    pub fn with_text(&self, text: String) -> Self {
        Document {
            id: self.id.clone(),
            text,
            metadata: self.metadata.clone(),
        }
    }

    /// Return a copy with one metadata field updated.
    ///
    /// If `key` already exists its value is replaced in place (preserving
    /// order); otherwise the pair is appended.
    pub fn with_metadata(&self, key: impl Into<String>, value: JsonValue) -> Self {
        let key = key.into();
        let mut metadata = self.metadata.clone();
        if let Some(slot) = metadata.iter_mut().find(|(k, _)| *k == key) {
            slot.1 = value;
        } else {
            metadata.push((key, value));
        }
        Document {
            id: self.id.clone(),
            text: self.text.clone(),
            metadata,
        }
    }

    /// Look up a metadata field by key.
    pub fn get_metadata(&self, key: &str) -> Option<&JsonValue> {
        self.metadata.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }
}

impl AsRef<Document> for Document {
    fn as_ref(&self) -> &Document {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_order_and_updates() {
        let doc = Document::new(
            "id1",
            "hola",
            vec![
                ("url".to_string(), JsonValue::Str("u".into())),
                ("score".to_string(), JsonValue::Float(0.5)),
            ],
        );
        assert_eq!(doc.get_metadata("url"), Some(&JsonValue::Str("u".into())));
        let updated = doc.with_metadata("score", JsonValue::Float(0.9));
        assert_eq!(
            updated
                .metadata
                .iter()
                .map(|(k, _)| k.as_str())
                .collect::<Vec<_>>(),
            vec!["url", "score"]
        );
        assert_eq!(updated.get_metadata("score"), Some(&JsonValue::Float(0.9)));
        let added = updated.with_metadata("lang", JsonValue::Str("es".into()));
        assert_eq!(added.metadata.last().unwrap().0, "lang");
        let changed = doc.with_text("adiós".into());
        assert_eq!(changed.text, "adiós");
        assert_eq!(changed.id, "id1");
        assert_eq!(changed.metadata, doc.metadata);
    }
}
