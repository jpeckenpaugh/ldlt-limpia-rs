//! Integration tests for multi-country PII packs through the `limpia` CLI.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use limpia::io::read_jsonl;
use limpia::json::{parse_json, JsonValue};
use limpia::pii::{parse_countries, scrub_with_countries, PiiCountry};

static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_limpia")
}

fn temp_dir(label: &str) -> PathBuf {
    let n = NEXT_DIR.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "limpia_pii_countries_{}_{}_{}",
        std::process::id(),
        label,
        n
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn run_cli(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(bin()).args(args).output().unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn json_escape(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out
}

fn write_jsonl(path: &Path, docs: &[(&str, &str)]) {
    let mut content = String::new();
    for (id, text) in docs {
        content.push_str(&format!(
            "{{\"id\": \"{}\", \"text\": \"{}\"}}\n",
            json_escape(id),
            json_escape(text)
        ));
    }
    fs::write(path, content).unwrap();
}

fn int(v: &JsonValue, key: &str) -> i64 {
    v.get(key).and_then(|x| x.as_i64()).unwrap()
}

struct CliResult {
    code: i32,
    stderr: String,
    texts: Vec<String>,
    report: JsonValue,
}

fn run_pii_case(label: &str, countries: Option<&str>, docs: &[(&str, &str)]) -> CliResult {
    let dir = temp_dir(label);
    let input = dir.join("in.jsonl");
    let output = dir.join("out.jsonl");
    let report = dir.join("report.json");
    write_jsonl(&input, docs);
    let mut args = vec![
        "run",
        input.to_str().unwrap(),
        output.to_str().unwrap(),
        "--no-quality",
        "--pii",
        "--report",
        report.to_str().unwrap(),
    ];
    if let Some(list) = countries {
        args.push("--pii-countries");
        args.push(list);
    }
    let (code, _stdout, stderr) = run_cli(&args);
    if code != 0 {
        return CliResult {
            code,
            stderr,
            texts: Vec::new(),
            report: JsonValue::Null,
        };
    }
    let parsed = read_jsonl(output.to_str().unwrap(), "text", "id").unwrap();
    let texts = parsed.into_iter().map(|d| d.text).collect();
    let report = parse_json(&fs::read_to_string(&report).unwrap()).unwrap();
    CliResult {
        code,
        stderr,
        texts,
        report,
    }
}

fn assert_counters(cli: &CliResult, expected: &[(&str, i64)]) {
    let steps = cli.report.get("steps").unwrap().as_array().unwrap();
    let pii = &steps[0];
    assert_eq!(pii.get("name").and_then(|v| v.as_str()), Some("pii"));
    let counters = pii.get("counters").unwrap();
    let entries = counters.as_object().unwrap();
    assert_eq!(
        entries.len(),
        expected.len(),
        "unexpected counters: {counters:?}"
    );
    for &(tag, value) in expected {
        assert_eq!(int(counters, tag), value, "tag={tag} counters={counters:?}");
    }
}

#[test]
fn each_country_pack_via_cli() {
    type Case = (
        &'static str,
        &'static str,
        &'static str,
        &'static [(&'static str, i64)],
    );
    let cases: &[Case] = &[
        (
            "cl",
            "Cliente: a@b.cl, RUT 12.345.678-5, tel +56 9 8765 4321, IP 192.168.0.1; inválido 12.345.678-9.",
            "Cliente: <EMAIL>, RUT <RUT>, tel <PHONE>, IP <IP>; inválido 12.345.678-9.",
            &[("EMAIL", 1), ("RUT", 1), ("PHONE", 1), ("IP", 1)],
        ),
        (
            "br",
            "Cliente: a@b.br, CPF 529.982.247-25, CNPJ 12.345.678/0001-95, tel +55 11 91234-5678, IP 10.0.0.1; inválidos 529.982.247-24 e 12.345.678/0001-94.",
            "Cliente: <EMAIL>, CPF <CPF>, CNPJ <CNPJ>, tel <PHONE>, IP <IP>; inválidos 529.982.247-24 e 12.345.678/0001-94.",
            &[("EMAIL", 1), ("CPF", 1), ("CNPJ", 1), ("PHONE", 1), ("IP", 1)],
        ),
        (
            "ar",
            "Cliente: a@b.ar, CUIT 30-12345678-1, CUIL 20-12345678-6, DNI 12.345.678, tel +54 9 11 1234 5678, IP 10.0.0.2; inválido 20-12345678-9 y sin etiqueta 12.345.678.",
            "Cliente: <EMAIL>, CUIT <CUIT>, CUIL <CUIL>, DNI <DNI>, tel <PHONE>, IP <IP>; inválido 20-12345678-9 y sin etiqueta 12.345.678.",
            &[
                ("EMAIL", 1),
                ("CUIT", 1),
                ("CUIL", 1),
                ("DNI", 1),
                ("PHONE", 1),
                ("IP", 1),
            ],
        ),
        (
            "pe",
            "Cliente: a@b.pe, RUC 20100070970, DNI 12345678, tel +51 9 8765 4321, IP 10.0.0.3; inválido 20100070971 y sin etiqueta 87654321.",
            "Cliente: <EMAIL>, RUC <RUC>, DNI <DNI>, tel <PHONE>, IP <IP>; inválido 20100070971 y sin etiqueta 87654321.",
            &[
                ("EMAIL", 1),
                ("RUC", 1),
                ("DNI", 1),
                ("PHONE", 1),
                ("IP", 1),
            ],
        ),
        (
            "co",
            "Cliente: a@b.co, NIT 900.123.456-8, CC 12.345.678, tel +57 300 123 4567, IP 10.0.0.4; inválido 900.123.456-7 y sin etiqueta 87654321.",
            "Cliente: <EMAIL>, NIT <NIT>, CC <CC>, tel <PHONE>, IP <IP>; inválido 900.123.456-7 y sin etiqueta 87654321.",
            &[
                ("EMAIL", 1),
                ("NIT", 1),
                ("CC", 1),
                ("PHONE", 1),
                ("IP", 1),
            ],
        ),
        (
            "bo",
            "Cliente: CI 12.345.678, Cédula 1.234.567, NIT 1234567890, tel +591 7 123 4567 y fijo (+591) 2 234 5678; sin etiqueta 12345678 y 12.345.678.",
            "Cliente: CI <CI>, Cédula <CI>, NIT <NIT>, tel <PHONE> y fijo <PHONE>; sin etiqueta 12345678 y 12.345.678.",
            &[("CI", 2), ("NIT", 1), ("PHONE", 2)],
        ),
        (
            "ec",
            "Cliente: Cédula: 1710034065, RUC: 1710034065001, cel +593 99 123 4567 y fijo (+593) 2 234 5678; inválida 1710034064.",
            "Cliente: Cédula: <CEDULA>, RUC: <RUC>, cel <PHONE> y fijo <PHONE>; inválida 1710034064.",
            &[("CEDULA", 1), ("RUC", 1), ("PHONE", 2)],
        ),
        (
            "py",
            "Cliente: CI 12.345.678, RUC 80012345-0, tel +595 981 123 456; sin etiqueta 12.345.678 y folio 80012345-1.",
            "Cliente: CI <CI>, RUC <RUC>, tel <PHONE>; sin etiqueta 12.345.678 y folio 80012345-1.",
            &[("CI", 1), ("RUC", 1), ("PHONE", 1)],
        ),
        (
            "uy",
            "Cliente: CI 1.234.567-2, RUT 21-100342-001-7, cel +598 99 123 456 y fijo (+598) 2 123 4567; inválido 1.234.567-3 y sin etiqueta 12345672.",
            "Cliente: CI <CI>, RUT <RUT>, cel <PHONE> y fijo <PHONE>; inválido 1.234.567-3 y sin etiqueta 12345672.",
            &[("CI", 1), ("RUT", 1), ("PHONE", 2)],
        ),
        (
            "ve",
            "Cliente: Cédula V-12.345.678, E-9.876.543, RIF J-07013380-5, cel +58 412 123 4567 y fijo (+58) 212 123 4567; inválido J-30468971-4.",
            "Cliente: Cédula <CI>, <CI>, RIF <RIF>, cel <PHONE> y fijo <PHONE>; inválido J-30468971-4.",
            &[("CI", 2), ("RIF", 1), ("PHONE", 2)],
        ),
    ];
    for (code, input, expected, counters) in cases {
        let cli = run_pii_case(code, Some(code), &[("doc", input)]);
        assert_eq!(cli.code, 0, "code={code} stderr={}", cli.stderr);
        assert_eq!(cli.texts, vec![expected.to_string()], "code={code}");
        assert_counters(&cli, counters);
    }
}

#[test]
fn multi_country_and_all_produce_same_deterministic_result() {
    let dir = temp_dir("multi");
    let multi = "a@multi.com cl 12.345.678-5 br 529.982.247-25 12.345.678/0001-95 \
                 ar 30-12345678-1 20-12345678-6 DNI 12.345.678 \
                 pe 20100070970 DNI 12345678 co 900.123.456-8 CC 1.020.304.050 \
                 phones +56 9 8765 4321 +55 11 91234-5678 +54 9 11 1234 5678 \
                 +51 9 8765 4321 +57 300 123 4567 ip 192.168.0.1";
    let expected = "<EMAIL> cl <RUT> br <CPF> <CNPJ> \
                    ar <CUIT> <CUIL> DNI <DNI> \
                    pe <RUC> DNI <DNI> co <NIT> CC <CC> \
                    phones <PHONE> <PHONE> <PHONE> <PHONE> <PHONE> ip <IP>";

    let explicit = run_pii_case("explicit", Some("cl,br,ar,pe,co"), &[("multi", multi)]);
    assert_eq!(explicit.code, 0, "stderr={}", explicit.stderr);
    assert_eq!(explicit.texts, vec![expected.to_string()]);
    assert_counters(
        &explicit,
        &[
            ("EMAIL", 1),
            ("RUT", 1),
            ("CPF", 1),
            ("CNPJ", 1),
            ("CUIT", 1),
            ("CUIL", 1),
            ("DNI", 2),
            ("RUC", 1),
            ("NIT", 1),
            ("CC", 1),
            ("PHONE", 5),
            ("IP", 1),
        ],
    );

    let all = run_pii_case("all", Some("all"), &[("multi", multi)]);
    assert_eq!(all.code, 0, "stderr={}", all.stderr);
    assert_eq!(all.texts, vec![expected.to_string()]);
    assert_counters(
        &all,
        &[
            ("EMAIL", 1),
            ("RUT", 1),
            ("CPF", 1),
            ("CNPJ", 1),
            ("CUIT", 1),
            ("CUIL", 1),
            ("DNI", 2),
            ("RUC", 1),
            ("NIT", 1),
            ("CC", 1),
            ("PHONE", 5),
            ("IP", 1),
        ],
    );

    // Same output/report bytes on repeated invocation (deterministic).
    let input = dir.join("in.jsonl");
    let out_a = dir.join("a.jsonl");
    let out_b = dir.join("b.jsonl");
    let rep_a = dir.join("a.json");
    let rep_b = dir.join("b.json");
    write_jsonl(&input, &[("multi", multi)]);
    for (out, rep) in [(&out_a, &rep_a), (&out_b, &rep_b)] {
        let (code, _, stderr) = run_cli(&[
            "run",
            input.to_str().unwrap(),
            out.to_str().unwrap(),
            "--no-quality",
            "--pii",
            "--pii-countries",
            "all",
            "--report",
            rep.to_str().unwrap(),
        ]);
        assert_eq!(code, 0, "stderr={stderr}");
    }
    assert_eq!(fs::read(&out_a).unwrap(), fs::read(&out_b).unwrap());
    assert_eq!(fs::read(&rep_a).unwrap(), fs::read(&rep_b).unwrap());
}

#[test]
fn context_gated_dni_and_cc_require_labels() {
    let ar = run_pii_case(
        "ar-gate",
        Some("ar"),
        &[(
            "ar",
            "DNI 12.345.678; documento 12.345.678; D.N.I. 1.234.567; otro 98765432.",
        )],
    );
    assert_eq!(ar.code, 0, "stderr={}", ar.stderr);
    assert_eq!(
        ar.texts,
        vec!["DNI <DNI>; documento 12.345.678; D.N.I. <DNI>; otro 98765432.".to_string()]
    );
    assert_counters(&ar, &[("DNI", 2)]);

    let pe = run_pii_case(
        "pe-gate",
        Some("pe"),
        &[(
            "pe",
            "DNI 12345678; documento 12345678; D.N.I. 12.345.678; folio 87654321.",
        )],
    );
    assert_eq!(pe.code, 0, "stderr={}", pe.stderr);
    assert_eq!(
        pe.texts,
        vec!["DNI <DNI>; documento 12345678; D.N.I. <DNI>; folio 87654321.".to_string()]
    );
    assert_counters(&pe, &[("DNI", 2)]);

    let co = run_pii_case(
        "co-gate",
        Some("co"),
        &[(
            "co",
            "CC 12.345.678; número 12.345.678; Cédula 1.020.304.050; otro 87654321.",
        )],
    );
    assert_eq!(co.code, 0, "stderr={}", co.stderr);
    assert_eq!(
        co.texts,
        vec!["CC <CC>; número 12.345.678; Cédula <CC>; otro 87654321.".to_string()]
    );
    assert_counters(&co, &[("CC", 2)]);
}

#[test]
fn whitespace_case_and_all_deduplication_parse() {
    let cli = run_pii_case(
        "spacing",
        Some("  BR , Ar ,  br  , PE "),
        &[(
            "doc",
            "a@b.mx CPF 529.982.247-25 CUIT 30-12345678-1 RUC 20100070970",
        )],
    );
    assert_eq!(cli.code, 0, "stderr={}", cli.stderr);
    assert_eq!(
        cli.texts,
        vec!["<EMAIL> CPF <CPF> CUIT <CUIT> RUC <RUC>".to_string()]
    );
    assert_counters(&cli, &[("EMAIL", 1), ("CPF", 1), ("CUIT", 1), ("RUC", 1)]);

    assert_eq!(
        parse_countries(" ALL , cl ").unwrap(),
        PiiCountry::ALL.to_vec()
    );
    assert_eq!(
        parse_countries("br, CL,br").unwrap(),
        vec![PiiCountry::Br, PiiCountry::Cl]
    );
    assert!(parse_countries("").is_err());
    assert!(parse_countries("  ").is_err());
    assert!(parse_countries(",,").is_err());
    let err = parse_countries("cl,xx").unwrap_err();
    assert!(err.contains("xx"), "err={err}");
    assert!(err.contains("cl"), "err={err}");
    assert!(err.contains("co"), "err={err}");
}

#[test]
fn invalid_country_code_exits_2_even_without_pii() {
    let dir = temp_dir("invalid");
    let input = dir.join("in.jsonl");
    let output = dir.join("out.jsonl");
    write_jsonl(&input, &[("a", "hola")]);

    for args in [
        vec![
            "run",
            input.to_str().unwrap(),
            output.to_str().unwrap(),
            "--no-quality",
            "--pii",
            "--pii-countries",
            "cl,zz",
        ],
        vec![
            "run",
            input.to_str().unwrap(),
            output.to_str().unwrap(),
            "--no-quality",
            "--exact-dedup",
            "--pii-countries=zz",
        ],
        vec![
            "run",
            input.to_str().unwrap(),
            output.to_str().unwrap(),
            "--no-quality",
            "--pii",
            "--pii-countries=",
        ],
    ] {
        let (code, _stdout, stderr) = run_cli(&args);
        assert_eq!(code, 2, "args={args:?} stderr={stderr}");
        assert!(stderr.contains("error:"), "stderr={stderr}");
        assert!(stderr.contains("pii-countries"), "stderr={stderr}");
        assert!(!output.exists(), "output should not be written");
    }
}

#[test]
fn pii_countries_flag_is_inert_without_pii() {
    let dir = temp_dir("inert");
    let input = dir.join("in.jsonl");
    let output = dir.join("out.jsonl");
    let report = dir.join("report.json");
    write_jsonl(
        &input,
        &[("a", "CPF 529.982.247-25 email a@b.br IP 10.0.0.1")],
    );
    let (code, _, stderr) = run_cli(&[
        "run",
        input.to_str().unwrap(),
        output.to_str().unwrap(),
        "--no-quality",
        "--exact-dedup",
        "--pii-countries",
        "br",
        "--report",
        report.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "stderr={stderr}");
    let docs = read_jsonl(output.to_str().unwrap(), "text", "id").unwrap();
    assert_eq!(docs[0].text, "CPF 529.982.247-25 email a@b.br IP 10.0.0.1");
    let report = parse_json(&fs::read_to_string(&report).unwrap()).unwrap();
    let steps = report.get("steps").unwrap().as_array().unwrap();
    assert_eq!(steps.len(), 1);
    assert_eq!(
        steps[0].get("name").and_then(|v| v.as_str()),
        Some("exact_dedup")
    );
}

#[test]
fn scrubbing_is_idempotent_for_multi_country() {
    let input = "a@multi.com; 12.345.678-5; 529.982.247-25; 12.345.678/0001-95; \
                 30-12345678-1; 20-12345678-6; DNI 12.345.678; 20100070970; DNI 12345678; \
                 900.123.456-8; CC 1.020.304.050; +56 9 8765 4321; +55 11 91234-5678; \
                 +54 9 11 1234 5678; +51 9 8765 4321; +57 300 123 4567; 192.168.0.1";
    let first = run_pii_case("idem1", Some("all"), &[("doc", input)]);
    assert_eq!(first.code, 0, "stderr={}", first.stderr);
    let second = run_pii_case("idem2", Some("all"), &[("doc", &first.texts[0])]);
    assert_eq!(second.code, 0, "stderr={}", second.stderr);
    assert_eq!(second.texts, first.texts);
    let steps = second.report.get("steps").unwrap().as_array().unwrap();
    let pii = &steps[0];
    assert_eq!(int(pii, "modified"), 0);
    assert!(pii.get("counters").unwrap().as_object().unwrap().is_empty());
}

#[test]
fn south_america_all_mode_tags_and_counters() {
    let input = concat!(
        "a@multi.com ",
        "cl RUT 12.345.678-5 ",
        "br CPF 529.982.247-25 CNPJ 12.345.678/0001-95 ",
        "ar CUIT 30-12345678-1 CUIL 20-12345678-6 DNI 12.345.678 ",
        "pe RUC 20100070970 DNI 12345678 ",
        "co NIT 900.123.456-8 CC 1.020.304.050 ",
        "bo CI 12.345.678 NIT 1234567890 ",
        "ec 1710034065 RUC 1710034065001 ",
        "py CI 12.345.678 RUC 80012345-0 ",
        "uy CI 1.234.567-2 RUT 21-100342-001-7 ",
        "ve Cédula V-12.345.678 RIF J-07013380-5 ",
        "phones +56 9 8765 4321 +55 11 91234-5678 +54 9 11 1234 5678 ",
        "+51 9 8765 4321 +57 300 123 4567 +591 7 123 4567 ",
        "+593 99 123 4567 +595 981 123 456 +598 99 123 456 +58 412 123 4567 ",
        "ip 192.168.0.1"
    );
    let expected = concat!(
        "<EMAIL> ",
        "cl RUT <RUT> ",
        "br CPF <CPF> CNPJ <CNPJ> ",
        "ar CUIT <CUIT> CUIL <CUIL> DNI <DNI> ",
        "pe RUC <RUC> DNI <DNI> ",
        "co NIT <NIT> CC <CC> ",
        "bo CI <CI> NIT <NIT> ",
        "ec <CEDULA> RUC <RUC> ",
        "py CI <CI> RUC <RUC> ",
        "uy CI <CI> RUT <RUT> ",
        "ve Cédula <CI> RIF <RIF> ",
        "phones <PHONE> <PHONE> <PHONE> ",
        "<PHONE> <PHONE> <PHONE> ",
        "<PHONE> <PHONE> <PHONE> <PHONE> ",
        "ip <IP>"
    );
    let cli = run_pii_case("south-america-all", Some("all"), &[("doc", input)]);
    assert_eq!(cli.code, 0, "stderr={}", cli.stderr);
    assert_eq!(cli.texts, vec![expected.to_string()]);
    assert_counters(
        &cli,
        &[
            ("EMAIL", 1),
            ("RUT", 2),
            ("CPF", 1),
            ("CNPJ", 1),
            ("CUIT", 1),
            ("CUIL", 1),
            ("DNI", 2),
            ("RUC", 3),
            ("NIT", 2),
            ("CC", 1),
            ("CI", 4),
            ("CEDULA", 1),
            ("RIF", 1),
            ("PHONE", 10),
            ("IP", 1),
        ],
    );

    let explicit = run_pii_case(
        "south-america-explicit",
        Some("cl,br,ar,pe,co,bo,ec,py,uy,ve"),
        &[("doc", input)],
    );
    assert_eq!(explicit.code, 0, "stderr={}", explicit.stderr);
    assert_eq!(explicit.texts, cli.texts);
    assert_eq!(
        explicit.report.get("steps"),
        cli.report.get("steps"),
        "all and explicit 10-country lists must match"
    );

    // A labelled "Cédula 1710034065" overlaps both Ecuador's CEDULA and
    // Colombia's context-gated CC rule; in all-mode it is left untouched
    // rather than mislabeled as CC.
    let ambiguous = run_pii_case(
        "ec-co-ambiguous",
        Some("all"),
        &[("doc", "Cédula 1710034065.")],
    );
    assert_eq!(ambiguous.code, 0, "stderr={}", ambiguous.stderr);
    assert_eq!(ambiguous.texts, vec!["Cédula 1710034065.".to_string()]);
    assert_counters(&ambiguous, &with_counters(&[]));

    // Idempotent: re-running on already-scrubbed output changes nothing.
    let second = run_pii_case("south-america-idem", Some("all"), &[("doc", &cli.texts[0])]);
    assert_eq!(second.code, 0, "stderr={}", second.stderr);
    assert_eq!(second.texts, cli.texts);
    let steps = second.report.get("steps").unwrap().as_array().unwrap();
    let pii = &steps[0];
    assert_eq!(int(pii, "modified"), 0);
    assert!(pii.get("counters").unwrap().as_object().unwrap().is_empty());
}

#[test]
fn new_country_codes_parse_and_roundtrip() {
    for code in ["bo", "ec", "py", "uy", "ve", "BO", " Ec ", "pY", "UY", "VE"] {
        let parsed = parse_countries(code).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].code(), code.trim().to_ascii_lowercase());
    }
    assert_eq!(
        parse_countries("all").unwrap(),
        vec![
            PiiCountry::Cl,
            PiiCountry::Br,
            PiiCountry::Ar,
            PiiCountry::Pe,
            PiiCountry::Co,
            PiiCountry::Bo,
            PiiCountry::Ec,
            PiiCountry::Py,
            PiiCountry::Uy,
            PiiCountry::Ve,
        ]
    );
    assert_eq!(
        parse_countries("ve, bo, VE, ec").unwrap(),
        vec![PiiCountry::Ve, PiiCountry::Bo, PiiCountry::Ec,]
    );
    let err = parse_countries("cl,zz").unwrap_err();
    for code in ["bo", "ec", "py", "uy", "ve", "all"] {
        assert!(err.contains(code), "err={err}");
    }
}

fn all_zero_counters() -> [(&'static str, i64); 15] {
    [
        ("CC", 0),
        ("CEDULA", 0),
        ("CI", 0),
        ("CNPJ", 0),
        ("CPF", 0),
        ("CUIL", 0),
        ("CUIT", 0),
        ("DNI", 0),
        ("EMAIL", 0),
        ("IP", 0),
        ("NIT", 0),
        ("PHONE", 0),
        ("RIF", 0),
        ("RUC", 0),
        ("RUT", 0),
    ]
}

fn with_counters(overrides: &[(&'static str, i64)]) -> Vec<(&'static str, i64)> {
    let mut all = all_zero_counters().to_vec();
    for &(tag, value) in overrides {
        let slot = all
            .iter_mut()
            .find(|(candidate, _)| *candidate == tag)
            .unwrap_or_else(|| panic!("unknown tag {tag}"));
        slot.1 = value;
    }
    // CLI reports only nonzero counters.
    all.into_iter().filter(|(_, value)| *value != 0).collect()
}

#[test]
fn all_mode_context_disambiguates_overlapping_ids() {
    let cli = run_pii_case(
        "overlap-context",
        Some("all"),
        &[(
            "doc",
            "Perú RUC 20123456786; Argentina CUIL 20123456786; CUIT 30-12345678-1; DNI 12.345.678.",
        )],
    );
    assert_eq!(cli.code, 0, "stderr={}", cli.stderr);
    assert_eq!(
        cli.texts,
        vec!["Perú RUC <RUC>; Argentina CUIL <CUIL>; CUIT <CUIT>; DNI <DNI>.".to_string()]
    );
    assert_counters(
        &cli,
        &with_counters(&[("RUC", 1), ("CUIL", 1), ("CUIT", 1), ("DNI", 1)]),
    );
}

#[test]
fn bare_ambiguous_eleven_digit_left_untouched_in_all_but_scrubbed_single_country() {
    let text = "Número 20123456786 fin.";

    // 20123456786 is valid as both a Peruvian RUC and an Argentine CUIL, so
    // without a context label `all` mode must not guess.
    let all = run_pii_case("ambiguous-all", Some("all"), &[("doc", text)]);
    assert_eq!(all.code, 0, "stderr={}", all.stderr);
    assert_eq!(all.texts, vec![text.to_string()]);
    assert_counters(&all, &with_counters(&[]));

    let pe = run_pii_case("ambiguous-pe", Some("pe"), &[("doc", text)]);
    assert_eq!(pe.code, 0, "stderr={}", pe.stderr);
    assert_eq!(pe.texts, vec!["Número <RUC> fin.".to_string()]);
    assert_counters(&pe, &[("RUC", 1)]);

    let ar = run_pii_case("ambiguous-ar", Some("ar"), &[("doc", text)]);
    assert_eq!(ar.code, 0, "stderr={}", ar.stderr);
    assert_eq!(ar.texts, vec!["Número <CUIL> fin.".to_string()]);
    assert_counters(&ar, &[("CUIL", 1)]);
}

#[test]
fn all_mode_same_tag_dni_overlap_counted_once() {
    let cli = run_pii_case(
        "dni-once",
        Some("all"),
        &[("doc", "DNI 12.345.678 y DNI 12345678.")],
    );
    assert_eq!(cli.code, 0, "stderr={}", cli.stderr);
    assert_eq!(cli.texts, vec!["DNI <DNI> y DNI <DNI>.".to_string()]);
    assert_counters(&cli, &with_counters(&[("DNI", 2)]));
}

#[test]
fn all_mode_ambiguous_overlap_does_not_block_non_overlapping_matches() {
    let cli = run_pii_case(
        "multi-nonoverlap",
        Some("all"),
        &[(
            "doc",
            "x 20123456786 CPF 529.982.247-25 RUT 12.345.678-5 NIT 900.123.456-8 \
             CC 1.020.304.050 +56 9 1234 5678 hola@ejemplo.cl 192.168.0.1",
        )],
    );
    assert_eq!(cli.code, 0, "stderr={}", cli.stderr);
    assert_eq!(
        cli.texts,
        vec![
            "x 20123456786 CPF <CPF> RUT <RUT> NIT <NIT> CC <CC> <PHONE> <EMAIL> <IP>".to_string()
        ]
    );
    assert_counters(
        &cli,
        &with_counters(&[
            ("CPF", 1),
            ("RUT", 1),
            ("NIT", 1),
            ("CC", 1),
            ("PHONE", 1),
            ("EMAIL", 1),
            ("IP", 1),
        ]),
    );
}

#[test]
fn library_api_tag_order_and_selection() {
    let (text, counts) = scrub_with_countries("a@b.br 529.982.247-25", &[PiiCountry::Br]);
    assert_eq!(text, "<EMAIL> <CPF>");
    assert_eq!(
        counts,
        vec![
            ("CNPJ".to_string(), 0),
            ("CPF".to_string(), 1),
            ("EMAIL".to_string(), 1),
            ("IP".to_string(), 0),
            ("PHONE".to_string(), 0),
        ]
    );
    let (text, counts) = scrub_with_countries("+55 11 91234-5678", &[PiiCountry::Br]);
    assert_eq!(text, "<PHONE>");
    assert_eq!(counts.iter().find(|(t, _)| t == "PHONE").unwrap().1, 1);
}
