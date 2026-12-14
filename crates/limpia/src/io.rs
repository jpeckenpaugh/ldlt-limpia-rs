//! JSONL input and output.
//!
//! Plain `.jsonl` files are read and written directly. Paths ending in `.gz`
//! are transparently decoded/encoded with the local zero-dependency `pacn`
//! streaming GZIP codec. Reads use bounded 64 KiB input/output chunks and
//! accept Python-style headers (FNAME/FEXTRA/FCOMMENT/FHCRC) and concatenated
//! members. Writes feed the encoder fixed 64 KiB uncompressed chunks so the
//! compressed bytes are deterministic (MTIME=0, XFL=0, OS=255) regardless of
//! document boundaries.

use std::fs;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::Path;

use pacn::stream::{GzipDecoder, GzipEncoder, StreamError};

use crate::document::Document;
use crate::json::{parse_json, to_json_string, JsonValue};

/// Fixed streaming chunk size (input/output for reads, uncompressed input for
/// writes). Keeping write chunks independent of document boundaries makes the
/// compressed stream deterministic.
const GZIP_CHUNK: usize = 64 * 1024;

fn is_gzip_path(path: &str) -> bool {
    path.ends_with(".gz")
}

fn stream_error_message(err: StreamError) -> &'static str {
    match err {
        StreamError::BadFormat => "bad format",
        StreamError::Unsupported => "unsupported compression method",
        StreamError::InvalidData => "invalid DEFLATE data",
        StreamError::InvalidBackref => "invalid back-reference",
        StreamError::CrcMismatch => "CRC mismatch",
        StreamError::SizeMismatch => "size mismatch",
        StreamError::Truncated => "truncated stream",
        StreamError::InvalidState => "invalid encoder state",
    }
}

fn decode_gzip_file(path: &str) -> Result<Vec<u8>, String> {
    let file = fs::File::open(path).map_err(|e| format!("{path}: failed to read file: {e}"))?;
    let mut reader = BufReader::with_capacity(GZIP_CHUNK, file);
    let mut decoder = GzipDecoder::new();
    let mut in_buf = [0u8; GZIP_CHUNK];
    let mut out_buf = [0u8; GZIP_CHUNK];
    let mut decoded: Vec<u8> = Vec::new();
    let mut in_start = 0usize;
    let mut in_end = 0usize;
    let mut eof = false;

    loop {
        if in_start == in_end && !eof {
            match reader.read(&mut in_buf) {
                Ok(0) => eof = true,
                Ok(n) => {
                    in_start = 0;
                    in_end = n;
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(format!("{path}: gzip read failed: {e}")),
            }
        }
        let input = &in_buf[in_start..in_end];
        let (consumed, written) = decoder
            .decode(input, &mut out_buf)
            .map_err(|e| format!("{path}: invalid gzip: {}", stream_error_message(e)))?;
        in_start += consumed;
        if written > 0 {
            decoded.extend_from_slice(&out_buf[..written]);
        }
        if consumed == 0 && written == 0 {
            if eof && in_start == in_end {
                break;
            }
            if !input.is_empty() {
                return Err(format!("{path}: invalid gzip: decoder made no progress"));
            }
        }
    }

    decoder
        .finish()
        .map_err(|e| format!("{path}: invalid gzip: {}", stream_error_message(e)))?;
    Ok(decoded)
}

fn write_gzip_file<D: AsRef<Document>>(
    docs: &[D],
    path: &str,
    text_key: &str,
    id_key: &str,
) -> Result<usize, String> {
    let p = Path::new(path);
    if let Some(parent) = p.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("{path}: failed to create parent directory: {e}"))?;
        }
    }
    let file = fs::File::create(p).map_err(|e| format!("{path}: failed to create file: {e}"))?;
    let mut writer = BufWriter::with_capacity(GZIP_CHUNK, file);
    let mut encoder = GzipEncoder::new();
    let mut out_buf = [0u8; GZIP_CHUNK];
    let mut pending: Vec<u8> = Vec::with_capacity(GZIP_CHUNK);
    let mut count = 0usize;

    let feed = |encoder: &mut GzipEncoder,
                writer: &mut BufWriter<fs::File>,
                out_buf: &mut [u8; GZIP_CHUNK],
                chunk: &[u8]|
     -> Result<(), String> {
        let mut offset = 0usize;
        while offset < chunk.len() {
            let (consumed, written) = encoder
                .encode(&chunk[offset..], out_buf)
                .map_err(|e| format!("{path}: gzip write failed: {}", stream_error_message(e)))?;
            if written > 0 {
                writer
                    .write_all(&out_buf[..written])
                    .map_err(|e| format!("{path}: write failed: {e}"))?;
            }
            offset += consumed;
            if consumed == 0 && written == 0 {
                return Err(format!(
                    "{path}: gzip write failed: encoder made no progress"
                ));
            }
        }
        Ok(())
    };

    for doc in docs {
        let doc = doc.as_ref();
        let record = document_to_json(doc, text_key, id_key);
        let line = to_json_string(&record);
        pending.extend_from_slice(line.as_bytes());
        pending.push(b'\n');
        count += 1;
        while pending.len() >= GZIP_CHUNK {
            feed(
                &mut encoder,
                &mut writer,
                &mut out_buf,
                &pending[..GZIP_CHUNK],
            )?;
            pending.drain(..GZIP_CHUNK);
        }
    }
    if !pending.is_empty() {
        feed(&mut encoder, &mut writer, &mut out_buf, &pending)?;
        pending.clear();
    }

    loop {
        let written = encoder
            .finish(&mut out_buf)
            .map_err(|e| format!("{path}: gzip write failed: {}", stream_error_message(e)))?;
        if written > 0 {
            writer
                .write_all(&out_buf[..written])
                .map_err(|e| format!("{path}: write failed: {e}"))?;
        }
        if encoder.is_finished() {
            break;
        }
        if written == 0 {
            return Err(format!(
                "{path}: gzip write failed: encoder made no progress"
            ));
        }
    }

    writer
        .flush()
        .map_err(|e| format!("{path}: flush failed: {e}"))?;
    Ok(count)
}

/// Build the JSON record for a document.
///
/// The object starts with `id_key`, then `text_key`, followed by metadata in
/// its stored order. As in Python's `{id_key: ..., text_key: ..., **metadata}`,
/// metadata entries with the same key replace the earlier value in place.
pub fn document_to_json(doc: &Document, text_key: &str, id_key: &str) -> JsonValue {
    let mut record = JsonValue::Object(Vec::new());
    record.set(id_key, JsonValue::Str(doc.id.clone()));
    record.set(text_key, JsonValue::Str(doc.text.clone()));
    for (key, value) in &doc.metadata {
        record.set(key, value.clone());
    }
    record
}

/// Convert an id JSON value to the string used as `Document.id`.
///
/// Mirrors Python `str(value)` for the common scalar types; `null` is handled
/// by the caller as "missing" and replaced with the generated `<stem>:<line>`.
fn id_value_to_string(value: &JsonValue) -> String {
    match value {
        JsonValue::Str(s) => s.clone(),
        JsonValue::Int(i) => i.to_string(),
        JsonValue::Float(f) => crate::json::format_json_float(*f),
        JsonValue::Bool(true) => "True".to_string(),
        JsonValue::Bool(false) => "False".to_string(),
        JsonValue::Null => "None".to_string(),
        other => to_json_string(other),
    }
}

/// Read a JSONL file into documents.
///
/// Blank lines are skipped (while still counting toward line numbers). A
/// record without an `id_key` (or whose id is `null`) gets
/// `<stem>:<line>`, where `<stem>` is the file name before the first `.`.
/// All fields other than `text_key`/`id_key` are kept in metadata in original
/// order. Malformed records and missing/non-string text fields report
/// `path:lineno` in the error.
pub fn read_jsonl(path: &str, text_key: &str, id_key: &str) -> Result<Vec<Document>, String> {
    let content = if is_gzip_path(path) {
        let bytes = decode_gzip_file(path)?;
        String::from_utf8(bytes)
            .map_err(|e| format!("{path}: invalid UTF-8 in gzip stream: {e}"))?
    } else {
        fs::read_to_string(path).map_err(|e| format!("{path}: failed to read file: {e}"))?
    };
    let stem = Path::new(path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .split('.')
        .next()
        .unwrap_or("")
        .to_string();

    let mut docs = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let lineno = idx + 1;
        if line.trim().is_empty() {
            continue;
        }
        let record =
            parse_json(line).map_err(|e| format!("{path}:{lineno}: invalid JSON ({e})"))?;
        let entries = match record {
            JsonValue::Object(entries) => entries,
            _ => return Err(format!("{path}:{lineno}: expected a JSON object")),
        };

        let mut text: Option<String> = None;
        let mut id: Option<String> = None;
        let mut metadata: Vec<(String, JsonValue)> = Vec::new();
        for (key, value) in entries {
            if key == text_key {
                match value {
                    JsonValue::Str(s) => text = Some(s),
                    _ => {
                        return Err(format!(
                            "{path}:{lineno}: missing string field '{text_key}'"
                        ));
                    }
                }
            } else if key == id_key {
                match value {
                    JsonValue::Null => id = None,
                    other => id = Some(id_value_to_string(&other)),
                }
            } else {
                metadata.push((key, value));
            }
        }
        let text =
            text.ok_or_else(|| format!("{path}:{lineno}: missing string field '{text_key}'"))?;
        let id = id.unwrap_or_else(|| format!("{stem}:{lineno}"));
        docs.push(Document::new(id, text, metadata));
    }
    Ok(docs)
}

/// Write documents as JSONL (UTF-8, `ensure_ascii=False`, `\n` line endings)
/// and return how many were written.
///
/// Parent directories are created as needed. Each record is
/// `document_to_json`, serialized with Python's default separators.
pub fn write_jsonl<D: AsRef<Document>>(
    docs: &[D],
    path: &str,
    text_key: &str,
    id_key: &str,
) -> Result<usize, String> {
    if is_gzip_path(path) {
        return write_gzip_file(docs, path, text_key, id_key);
    }
    let p = Path::new(path);
    if let Some(parent) = p.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("{path}: failed to create parent directory: {e}"))?;
        }
    }
    let file = fs::File::create(p).map_err(|e| format!("{path}: failed to create file: {e}"))?;
    let mut writer = BufWriter::new(file);
    let mut count = 0usize;
    for doc in docs {
        let doc = doc.as_ref();
        let record = document_to_json(doc, text_key, id_key);
        let line = to_json_string(&record);
        writer
            .write_all(line.as_bytes())
            .and_then(|_| writer.write_all(b"\n"))
            .map_err(|e| format!("{path}: write failed: {e}"))?;
        count += 1;
    }
    writer
        .flush()
        .map_err(|e| format!("{path}: flush failed: {e}"))?;
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn document_to_json_orders_id_text_then_metadata() {
        let doc = Document::new(
            "d1",
            "hola",
            vec![
                ("url".into(), JsonValue::Str("https://x".into())),
                ("score".into(), JsonValue::Float(0.5)),
            ],
        );
        let value = document_to_json(&doc, "text", "id");
        assert_eq!(
            to_json_string(&value),
            "{\"id\": \"d1\", \"text\": \"hola\", \"url\": \"https://x\", \"score\": 0.5}"
        );
    }

    fn temp_path(name: &str) -> String {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("limpia_io_test_{nanos}"));
        let _ = fs::create_dir_all(&dir);
        dir.join(name).to_string_lossy().into_owned()
    }

    #[test]
    fn roundtrip_and_default_ids() {
        let path = temp_path("nested/sample.extra.jsonl");
        let docs = vec![
            Document::new(
                "id1",
                "¿Cómo estás?",
                vec![("url".into(), JsonValue::Str("u".into()))],
            ),
            Document::new("id2", "segundo", vec![]),
        ];
        assert_eq!(write_jsonl(&docs, &path, "text", "id").unwrap(), 2);
        let raw = fs::read_to_string(&path).unwrap();
        assert_eq!(raw.lines().count(), 2);

        let read = read_jsonl(&path, "text", "id").unwrap();
        assert_eq!(read, docs);

        // Blank lines count toward line numbers, missing id uses stem:lineno.
        let path2 = temp_path("plain.jsonl");
        fs::write(&path2, "{\"text\":\"a\"}\n\n{\"text\":\"b\",\"x\":1}\n").unwrap();
        let parsed = read_jsonl(&path2, "text", "id").unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].id, "plain:1");
        assert_eq!(parsed[1].id, "plain:3");
        assert_eq!(parsed[1].metadata, vec![("x".into(), JsonValue::Int(1))]);
    }

    #[test]
    fn errors_report_path_and_line() {
        let path = temp_path("bad.jsonl");
        fs::write(&path, "{\"text\":\"ok\"}\n{\"id\":\"x\"}\n").unwrap();
        let err = read_jsonl(&path, "text", "id").unwrap_err();
        assert!(err.contains(&format!("{path}:2")), "err={err}");
        assert!(err.contains("text"));
        fs::write(&path, "{\"text\":\"ok\"}\nnot json\n").unwrap();
        let err = read_jsonl(&path, "text", "id").unwrap_err();
        assert!(err.contains(&format!("{path}:2")), "err={err}");
        assert!(err.contains("invalid JSON"));
    }

    fn fixture_path(name: &str) -> String {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("fixtures")
            .join(name)
            .to_string_lossy()
            .into_owned()
    }

    #[test]
    fn gzip_roundtrip_matches_plain_jsonl() {
        let dir_plain = temp_path("gz_plain.jsonl");
        let dir_gz = temp_path("gz_plain.jsonl.gz");
        let raw_plain = concat!(
            "{\"id\": \"doc-1\", \"text\": \"¿Cómo estás? España\", \"url\": \"https://ejemplo.es/1\"}\n",
            "\n",
            "{\"text\": \"segunda línea con ñ y acentos: camión\", \"score\": 2}\n",
            "{\"id\": 3, \"text\": \"tercera\", \"meta\": {\"a\": 1}}\n",
            "{\"id\": \"doc-4\", \"text\": \" línea con espacios \", \"tags\": [\"es\", \"ñ\"]}\n",
        );
        fs::write(&dir_plain, raw_plain).unwrap();
        let plain_docs = read_jsonl(&dir_plain, "text", "id").unwrap();
        assert_eq!(plain_docs.len(), 4);
        assert_eq!(plain_docs[1].id, "gz_plain:3");

        assert_eq!(write_jsonl(&plain_docs, &dir_gz, "text", "id").unwrap(), 4);
        let gz_docs = read_jsonl(&dir_gz, "text", "id").unwrap();
        assert_eq!(gz_docs, plain_docs);
        assert_eq!(gz_docs[0].text, "¿Cómo estás? España");
        assert_eq!(
            gz_docs[0].metadata,
            vec![("url".into(), JsonValue::Str("https://ejemplo.es/1".into()))]
        );
        assert_eq!(gz_docs[1].text, "segunda línea con ñ y acentos: camión");
        assert_eq!(gz_docs[2].id, "3");

        // Writing the same docs to plain and gzip yields identical
        // decompressed bytes.
        let plain_out = temp_path("gz_out.jsonl");
        let gz_out = temp_path("gz_out.jsonl.gz");
        write_jsonl(&plain_docs, &plain_out, "text", "id").unwrap();
        write_jsonl(&plain_docs, &gz_out, "text", "id").unwrap();
        let decompressed = decode_gzip_file(&gz_out).unwrap();
        assert_eq!(decompressed, fs::read(&plain_out).unwrap());
    }

    #[test]
    fn gzip_write_is_deterministic_and_streaming() {
        let mut docs = Vec::new();
        for i in 0..20 {
            let text = format!("documento {i}: {}", "texto con acentos ñ á é ".repeat(40));
            docs.push(Document::new(
                format!("id-{i}"),
                text,
                vec![("url".into(), JsonValue::Str(format!("https://x/{i}")))],
            ));
        }
        // A single document larger than several 64 KiB chunks.
        docs.push(Document::new(
            "big",
            "palabra repetida para comprimir bien ".repeat(12000),
            vec![],
        ));

        let a = temp_path("deterministic_a.jsonl.gz");
        let b = temp_path("deterministic_b.jsonl.gz");
        assert_eq!(write_jsonl(&docs, &a, "text", "id").unwrap(), docs.len());
        assert_eq!(write_jsonl(&docs, &b, "text", "id").unwrap(), docs.len());
        let raw_a = fs::read(&a).unwrap();
        let raw_b = fs::read(&b).unwrap();
        assert_eq!(raw_a, raw_b);
        assert_eq!(&raw_a[0..3], &[0x1f, 0x8b, 8]);
        assert_eq!(&raw_a[4..8], &[0, 0, 0, 0], "MTIME must be zero");
        assert_eq!(raw_a[8], 0, "XFL must be zero");
        assert_eq!(raw_a[9], 255, "OS must be 255");

        let decompressed = decode_gzip_file(&a).unwrap();
        assert!(!decompressed.contains(&b'\r'));
        assert!(decompressed.ends_with(b"\n"));
        let plain = temp_path("deterministic_plain.jsonl");
        write_jsonl(&docs, &plain, "text", "id").unwrap();
        assert_eq!(decompressed, fs::read(&plain).unwrap());
        assert_eq!(read_jsonl(&a, "text", "id").unwrap(), docs);
    }

    #[test]
    fn gzip_empty_corpus_is_valid_empty_member() {
        let path = temp_path("empty.jsonl.gz");
        assert_eq!(
            write_jsonl::<Document>(&[], &path, "text", "id").unwrap(),
            0
        );
        let raw = fs::read(&path).unwrap();
        assert!(
            raw.len() >= 20,
            "empty gzip member has header+block+trailer"
        );
        assert_eq!(&raw[0..3], &[0x1f, 0x8b, 8]);
        assert_eq!(&raw[4..8], &[0, 0, 0, 0]);
        assert_eq!(&raw[8..10], &[0, 255]);
        assert!(decode_gzip_file(&path).unwrap().is_empty());
        assert!(read_jsonl(&path, "text", "id").unwrap().is_empty());
    }

    #[test]
    fn gzip_reads_python_named_fixture() {
        let path = fixture_path("sample_from_python_named.jsonl.gz");
        let raw = fs::read(&path).unwrap();
        assert_eq!(raw[3] & 0x08, 0x08, "fixture has FNAME flag");
        assert_ne!(&raw[4..8], &[0, 0, 0, 0], "fixture has nonzero mtime");
        let docs = read_jsonl(&path, "text", "id").unwrap();
        assert_eq!(docs.len(), 3);
        assert_eq!(docs[0].id, "doc-1");
        assert_eq!(docs[0].text, "¿Cómo estás? España");
        assert_eq!(
            docs[0].metadata,
            vec![("url".into(), JsonValue::Str("https://ejemplo.es/1".into()))]
        );
        assert_eq!(docs[1].id, "sample_from_python_named:3");
        assert_eq!(docs[1].text, "segunda línea con ñ y acentos: camión");
        assert_eq!(docs[1].metadata, vec![("score".into(), JsonValue::Int(2))]);
        assert_eq!(docs[2].id, "3");
        assert_eq!(docs[2].text, "tercera");
        assert_eq!(
            docs[2].metadata,
            vec![(
                "meta".into(),
                JsonValue::Object(vec![("a".into(), JsonValue::Int(1))])
            )]
        );
    }

    #[test]
    fn gzip_reads_concatenated_python_members() {
        let path = fixture_path("concat_members.jsonl.gz");
        let raw = fs::read(&path).unwrap();
        assert_eq!(
            raw.windows(2).filter(|w| *w == [0x1f, 0x8b]).count(),
            2,
            "fixture contains two gzip members"
        );
        let docs = read_jsonl(&path, "text", "id").unwrap();
        let ids: Vec<&str> = docs.iter().map(|d| d.id.as_str()).collect();
        assert_eq!(ids, vec!["m1-a", "concat_members:2", "m2-a", "m2-b"]);
        let texts: Vec<&str> = docs.iter().map(|d| d.text.as_str()).collect();
        assert_eq!(
            texts,
            vec![
                "miembro uno",
                "sin id en línea dos",
                "miembro dos",
                "miembro dos b"
            ]
        );
    }

    #[test]
    fn gzip_corrupt_and_truncated_report_path_errors() {
        let fixture = fs::read(fixture_path("sample_from_python_named.jsonl.gz")).unwrap();

        let truncated = temp_path("truncated.jsonl.gz");
        fs::write(&truncated, &fixture[..fixture.len() - 5]).unwrap();
        let err = read_jsonl(&truncated, "text", "id").unwrap_err();
        assert!(
            err.starts_with(&format!("{truncated}: invalid gzip:")),
            "err={err}"
        );
        assert!(err.contains("truncated"), "err={err}");

        let corrupt = temp_path("corrupt.jsonl.gz");
        let mut bad = fixture.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0xff;
        fs::write(&corrupt, &bad).unwrap();
        let err = read_jsonl(&corrupt, "text", "id").unwrap_err();
        assert!(
            err.starts_with(&format!("{corrupt}: invalid gzip:")),
            "err={err}"
        );
        assert!(err.contains("size mismatch"), "err={err}");

        let not_gzip = temp_path("not_gzip.jsonl.gz");
        fs::write(&not_gzip, b"{\"text\":\"plain, not gzip\"}\n").unwrap();
        let err = read_jsonl(&not_gzip, "text", "id").unwrap_err();
        assert!(
            err.starts_with(&format!("{not_gzip}: invalid gzip:")),
            "err={err}"
        );

        let trailing = temp_path("trailing.jsonl.gz");
        let mut extra = fixture.clone();
        extra.extend_from_slice(b"trailing-garbage");
        fs::write(&trailing, extra).unwrap();
        let err = read_jsonl(&trailing, "text", "id").unwrap_err();
        assert!(
            err.starts_with(&format!("{trailing}: invalid gzip:")),
            "err={err}"
        );
    }
}
