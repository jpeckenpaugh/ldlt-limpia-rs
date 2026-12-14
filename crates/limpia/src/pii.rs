//! PII scrubbing pipeline integration.
//!
//! The actual engine and generic rules live in `limpia-pii-core`; country
//! rule packs live in the 28 `limpia-pii-*` country crates. This module wires
//! the default Chile pack (email -> RUT -> phone -> IPv4) and multi-country
//! selections into limpia's [`Transform`] pipeline.

use std::sync::OnceLock;

use limpia_pii_core::{EmailRule, Ipv4Rule, PiiRule, Scrubber};

use crate::document::Document;
use crate::pipeline::Transform;

/// Order used by the legacy `scrub` tuple return value.
pub const TAG_ORDER: [&str; 4] = ["EMAIL", "RUT", "PHONE", "IP"];

const VALID_CODES: &str = "cl, br, ar, pe, co, bo, ec, py, uy, ve, mx, gt, hn, sv, ni, cr, pa, cu, do, es, pt, gq, ao, mz, gw, cv, st, tl, all";

/// Country PII packs supported by the Rust port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PiiCountry {
    /// Chile (RUT, +56 phones).
    Cl,
    /// Brazil (CPF, CNPJ, +55 phones).
    Br,
    /// Argentina (CUIT/CUIL, context-gated DNI, +54 phones).
    Ar,
    /// Peru (RUC, context-gated DNI, +51 phones).
    Pe,
    /// Colombia (NIT, context-gated CC, +57 phones).
    Co,
    /// Bolivia (context-gated CI and NIT, +591 phones).
    Bo,
    /// Ecuador (checksum-validated cédula, natural-person RUC, +593 phones).
    Ec,
    /// Paraguay (context-gated CI, checksum-validated RUC, +595 phones).
    Py,
    /// Uruguay (context-gated/checksum CI, 12-digit RUT, +598 phones).
    Uy,
    /// Venezuela (V/E-prefixed or context-gated CI, checksum RIF, +58 phones).
    Ve,
    /// Mexico (CURP, RFC, +52 phones).
    Mx,
    /// Guatemala (DPI/CUI, NIT, +502 phones).
    Gt,
    /// Honduras (context-gated DNI and RTN, +504 phones).
    Hn,
    /// El Salvador (DUI, NIT, +503 phones).
    Sv,
    /// Nicaragua (context-gated CI, RUC, +505 phones).
    Ni,
    /// Costa Rica (CI, context-gated DIMEX, +506 phones).
    Cr,
    /// Panama (CI, context-gated RUC, +507 phones).
    Pa,
    /// Cuba (context-gated CI, +53 phones).
    Cu,
    /// Dominican Republic (CEDULA, RNC, +1 809/829/849 phones).
    Do,
    /// Spain (DNI, NIE, CIF, +34 phones).
    Es,
    /// Portugal (NIF, context-gated CC, +351 phones).
    Pt,
    /// Equatorial Guinea (context-gated DNI and NIF, +240 phones).
    Gq,
    /// Angola (BI, context-gated NIF, +244 phones).
    Ao,
    /// Mozambique (context-gated BI and NUIT, +258 phones).
    Mz,
    /// Guinea-Bissau (context-gated BI and NIF, +245 phones).
    Gw,
    /// Cabo Verde (context-gated BI and NIF, +238 phones).
    Cv,
    /// Sao Tome and Principe (context-gated BI and NIF, +239 phones).
    St,
    /// Timor-Leste (context-gated BI and NIF, +670 phones).
    Tl,
}

impl PiiCountry {
    /// All supported countries in canonical CLI order.
    pub const ALL: [PiiCountry; 28] = [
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
        PiiCountry::Mx,
        PiiCountry::Gt,
        PiiCountry::Hn,
        PiiCountry::Sv,
        PiiCountry::Ni,
        PiiCountry::Cr,
        PiiCountry::Pa,
        PiiCountry::Cu,
        PiiCountry::Do,
        PiiCountry::Es,
        PiiCountry::Pt,
        PiiCountry::Gq,
        PiiCountry::Ao,
        PiiCountry::Mz,
        PiiCountry::Gw,
        PiiCountry::Cv,
        PiiCountry::St,
        PiiCountry::Tl,
    ];

    /// Lowercase two-letter code used by `--pii-countries`.
    pub fn code(self) -> &'static str {
        match self {
            PiiCountry::Cl => "cl",
            PiiCountry::Br => "br",
            PiiCountry::Ar => "ar",
            PiiCountry::Pe => "pe",
            PiiCountry::Co => "co",
            PiiCountry::Bo => "bo",
            PiiCountry::Ec => "ec",
            PiiCountry::Py => "py",
            PiiCountry::Uy => "uy",
            PiiCountry::Ve => "ve",
            PiiCountry::Mx => "mx",
            PiiCountry::Gt => "gt",
            PiiCountry::Hn => "hn",
            PiiCountry::Sv => "sv",
            PiiCountry::Ni => "ni",
            PiiCountry::Cr => "cr",
            PiiCountry::Pa => "pa",
            PiiCountry::Cu => "cu",
            PiiCountry::Do => "do",
            PiiCountry::Es => "es",
            PiiCountry::Pt => "pt",
            PiiCountry::Gq => "gq",
            PiiCountry::Ao => "ao",
            PiiCountry::Mz => "mz",
            PiiCountry::Gw => "gw",
            PiiCountry::Cv => "cv",
            PiiCountry::St => "st",
            PiiCountry::Tl => "tl",
        }
    }

    /// Parse one country code case-insensitively.
    pub fn from_code(code: &str) -> Result<Self, String> {
        match code.trim().to_ascii_lowercase().as_str() {
            "cl" => Ok(PiiCountry::Cl),
            "br" => Ok(PiiCountry::Br),
            "ar" => Ok(PiiCountry::Ar),
            "pe" => Ok(PiiCountry::Pe),
            "co" => Ok(PiiCountry::Co),
            "bo" => Ok(PiiCountry::Bo),
            "ec" => Ok(PiiCountry::Ec),
            "py" => Ok(PiiCountry::Py),
            "uy" => Ok(PiiCountry::Uy),
            "ve" => Ok(PiiCountry::Ve),
            "mx" => Ok(PiiCountry::Mx),
            "gt" => Ok(PiiCountry::Gt),
            "hn" => Ok(PiiCountry::Hn),
            "sv" => Ok(PiiCountry::Sv),
            "ni" => Ok(PiiCountry::Ni),
            "cr" => Ok(PiiCountry::Cr),
            "pa" => Ok(PiiCountry::Pa),
            "cu" => Ok(PiiCountry::Cu),
            "do" => Ok(PiiCountry::Do),
            "es" => Ok(PiiCountry::Es),
            "pt" => Ok(PiiCountry::Pt),
            "gq" => Ok(PiiCountry::Gq),
            "ao" => Ok(PiiCountry::Ao),
            "mz" => Ok(PiiCountry::Mz),
            "gw" => Ok(PiiCountry::Gw),
            "cv" => Ok(PiiCountry::Cv),
            "st" => Ok(PiiCountry::St),
            "tl" => Ok(PiiCountry::Tl),
            other => Err(format!(
                "invalid country code '{other}' (valid: {VALID_CODES})"
            )),
        }
    }

    /// The country's rules in their canonical registration order.
    fn rules(self) -> Vec<Box<dyn PiiRule>> {
        match self {
            PiiCountry::Cl => limpia_pii_cl::rules(),
            PiiCountry::Br => limpia_pii_br::rules(),
            PiiCountry::Ar => limpia_pii_ar::rules(),
            PiiCountry::Pe => limpia_pii_pe::rules(),
            PiiCountry::Co => limpia_pii_co::rules(),
            PiiCountry::Bo => limpia_pii_bo::rules(),
            PiiCountry::Ec => limpia_pii_ec::rules(),
            PiiCountry::Py => limpia_pii_py::rules(),
            PiiCountry::Uy => limpia_pii_uy::rules(),
            PiiCountry::Ve => limpia_pii_ve::rules(),
            PiiCountry::Mx => limpia_pii_mx::rules(),
            PiiCountry::Gt => limpia_pii_gt::rules(),
            PiiCountry::Hn => limpia_pii_hn::rules(),
            PiiCountry::Sv => limpia_pii_sv::rules(),
            PiiCountry::Ni => limpia_pii_ni::rules(),
            PiiCountry::Cr => limpia_pii_cr::rules(),
            PiiCountry::Pa => limpia_pii_pa::rules(),
            PiiCountry::Cu => limpia_pii_cu::rules(),
            PiiCountry::Do => limpia_pii_do::rules(),
            PiiCountry::Es => limpia_pii_es::rules(),
            PiiCountry::Pt => limpia_pii_pt::rules(),
            PiiCountry::Gq => limpia_pii_gq::rules(),
            PiiCountry::Ao => limpia_pii_ao::rules(),
            PiiCountry::Mz => limpia_pii_mz::rules(),
            PiiCountry::Gw => limpia_pii_gw::rules(),
            PiiCountry::Cv => limpia_pii_cv::rules(),
            PiiCountry::St => limpia_pii_st::rules(),
            PiiCountry::Tl => limpia_pii_tl::rules(),
        }
    }
}

/// Parse a comma-separated list of country codes.
///
/// Codes are case-insensitive and surrounding whitespace is ignored. `all`
/// expands to `cl,br,ar,pe,co,bo,ec,py,uy,ve,mx,gt,hn,sv,ni,cr,pa,cu,do,es,pt,gq,ao,mz,gw,cv,st,tl`. Duplicates are removed while preserving the
/// first-seen order. Empty input (or a list with no codes) is rejected.
pub fn parse_countries(list: &str) -> Result<Vec<PiiCountry>, String> {
    if list.trim().is_empty() {
        return Err(format!("empty country list (valid: {VALID_CODES})"));
    }
    let mut countries = Vec::new();
    for raw in list.split(',') {
        let token = raw.trim();
        if token.is_empty() {
            continue;
        }
        if token.eq_ignore_ascii_case("all") {
            for country in PiiCountry::ALL {
                if !countries.contains(&country) {
                    countries.push(country);
                }
            }
        } else {
            let country = PiiCountry::from_code(token)?;
            if !countries.contains(&country) {
                countries.push(country);
            }
        }
    }
    if countries.is_empty() {
        return Err(format!("empty country list (valid: {VALID_CODES})"));
    }
    Ok(countries)
}
/// Build the rule pack for the selected countries in registration order.
///
/// Generic email always runs first and IPv4 always last; country rules are
/// appended in the given country order. [`Scrubber`] stably sorts by phase,
/// yielding email -> national IDs (country order) -> phones (country order)
/// -> IPv4.
pub fn rules_for(countries: &[PiiCountry]) -> Vec<Box<dyn PiiRule>> {
    let mut rules: Vec<Box<dyn PiiRule>> = vec![Box::new(EmailRule)];
    for &country in countries {
        rules.extend(country.rules());
    }
    rules.push(Box::new(Ipv4Rule));
    rules
}

/// Build the default Chile rule pack in registration order.
///
/// The core engine stably sorts by phase, resulting in email, RUT, phone, IP.
pub fn default_rules() -> Vec<Box<dyn PiiRule>> {
    rules_for(&[PiiCountry::Cl])
}

/// Default scrubber for the Chile pipeline.
pub fn default_scrubber() -> Scrubber {
    Scrubber::new(default_rules())
}

/// Replace PII with typed tags; return the new text and counts per tag.
///
/// Rules run in a fixed order (email, RUT, phone, IP), each on the output of
/// the previous. Counts always include all four tags (`EMAIL`, `RUT`, `PHONE`,
/// `IP`) in that order, even when zero.
pub fn scrub(text: &str) -> (String, Vec<(String, usize)>) {
    static SCRUBBER: OnceLock<Scrubber> = OnceLock::new();
    let scrubber = SCRUBBER.get_or_init(default_scrubber);
    let result = scrubber.scrub(text);
    let counts = TAG_ORDER
        .iter()
        .map(|&tag| (tag.to_string(), result.count(tag)))
        .collect();
    (result.text, counts)
}

/// Replace PII for an explicit country selection.
///
/// Counts include every tag declared by the selected rules (zero entries
/// included) in lexicographic tag order.
pub fn scrub_with_countries(
    text: &str,
    countries: &[PiiCountry],
) -> (String, Vec<(String, usize)>) {
    let scrubber = Scrubber::new(rules_for(countries));
    let result = scrubber.scrub(text);
    let counts = result.counts_vec();
    (result.text, counts)
}

/// Transform that replaces PII with typed tags.
///
/// The scrubber rules are built once at construction (not per document).
pub struct PIIScrubber {
    scrubber: Scrubber,
}

impl PIIScrubber {
    /// Chile default (identical to the legacy PII step).
    pub fn new() -> Self {
        Self::default()
    }

    /// Build a PII step for the selected countries (in the given order).
    pub fn with_countries(countries: &[PiiCountry]) -> Self {
        Self {
            scrubber: Scrubber::new(rules_for(countries)),
        }
    }
}

impl Default for PIIScrubber {
    fn default() -> Self {
        Self {
            scrubber: Scrubber::new(default_rules()),
        }
    }
}

impl Transform for PIIScrubber {
    fn name(&self) -> &str {
        "pii"
    }

    fn apply(&self, doc: &Document) -> (Document, Vec<(String, usize)>) {
        let result = self.scrubber.scrub(&doc.text);
        let counts = result.counts_vec();
        let new_doc = if result.text != doc.text {
            doc.with_text(result.text)
        } else {
            doc.clone()
        };
        (new_doc, counts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn counts_map(counts: &[(String, usize)]) -> BTreeMap<String, usize> {
        counts.iter().cloned().collect()
    }

    #[test]
    fn valid_ruts_replaced_invalid_kept() {
        let text =
            "El contribuyente con RUT 12.345.678-5 declaró; el folio 12.345.678-9 no corresponde.";
        let (out, counts) = scrub(text);
        assert_eq!(
            out,
            "El contribuyente con RUT <RUT> declaró; el folio 12.345.678-9 no corresponde."
        );
        assert_eq!(counts_map(&counts)["RUT"], 1);
        assert_eq!(counts_map(&counts)["EMAIL"], 0);
    }

    #[test]
    fn chilean_phone_formats() {
        for phone in [
            "+56 9 8765 4321",
            "+56987654321",
            "+56 2 2345 6789",
            "+56-32-123-4567",
            "(+56) 9 1234 5678",
            "+56 (2) 2345 6789",
        ] {
            let text = format!("Llámenos al {} de lunes a viernes.", phone);
            let (out, counts) = scrub(&text);
            assert_eq!(
                out, "Llámenos al <PHONE> de lunes a viernes.",
                "phone={}",
                phone
            );
            assert_eq!(counts_map(&counts)["PHONE"], 1);
        }
    }

    #[test]
    fn phone_negatives() {
        for phone in [
            "+56 1 2345 6789",
            "+56 9 1234 567",
            "+56 9 1234 56789",
            "+1 415 555 0100",
            "9 8765 4321",
            "+56 9 1234 5678 9",
            "+56 2 2345 6789 0",
            "+56 9 1234-5678-9",
            "+56 9 1234\n5678",
        ] {
            let text = format!("Número: {}.", phone);
            assert_eq!(scrub(&text).0, text, "phone={}", phone);
        }
    }

    #[test]
    fn longer_number_after_prefix_left_whole() {
        let text = "fax +56 2 2345 6789 0 y celular +56 9 8765 4321.";
        assert_eq!(scrub(text).0, "fax +56 2 2345 6789 0 y celular <PHONE>.");
        assert_eq!(
            scrub("Llame al +56 9 8765 4321. 2 operadores atienden.").0,
            "Llame al <PHONE>. 2 operadores atienden."
        );
        assert_eq!(
            scrub("Código +56 9 8765 4321.5 no es un teléfono.").0,
            "Código +56 9 8765 4321.5 no es un teléfono."
        );
    }

    #[test]
    fn labelled_dotted_numbers_are_not_ips() {
        for labelled in [
            "versión 1.2.3.4",
            "Version 10.0.19.2",
            "v1.2.3.4",
            "Art. 3.1.2.4",
            "artículo 2.1.1.5",
            "sección 4.2.1.1",
            "N° 1.1.2.3",
        ] {
            let text = format!("Ver {} del documento.", labelled);
            assert_eq!(scrub(&text).0, text, "labelled={}", labelled);
        }
    }

    #[test]
    fn unlabelled_dotted_quads_are_ips() {
        assert_eq!(
            scrub("Ver 3.1.2.4 del documento.").0,
            "Ver <IP> del documento."
        );
        assert_eq!(
            scrub("Conéctese a 10.0.0.1 desde la red.").0,
            "Conéctese a <IP> desde la red."
        );
    }

    #[test]
    fn email_and_ip() {
        let text = "Escriba a contacto@municipalidad.cl o a juan.perez+boletin@correo.uc.cl; el servidor 192.168.0.1 respondió, pero 256.1.1.1 y la versión 1.2.3.4.5 no son IP.";
        let (out, counts) = scrub(text);
        assert_eq!(
            out,
            "Escriba a <EMAIL> o a <EMAIL>; el servidor <IP> respondió, pero 256.1.1.1 y la versión 1.2.3.4.5 no son IP."
        );
        let map = counts_map(&counts);
        assert_eq!(map["EMAIL"], 2);
        assert_eq!(map["RUT"], 0);
        assert_eq!(map["PHONE"], 0);
        assert_eq!(map["IP"], 1);
        assert_eq!(
            counts
                .iter()
                .map(|(tag, _)| tag.as_str())
                .collect::<Vec<_>>(),
            vec!["EMAIL", "RUT", "PHONE", "IP"]
        );
    }

    #[test]
    fn email_matched_before_numbers_inside_it() {
        let (out, counts) = scrub("Mi correo es rut12345678-5@empresa.cl.");
        assert_eq!(out, "Mi correo es <EMAIL>.");
        assert_eq!(counts_map(&counts)["RUT"], 0);
    }

    #[test]
    fn prices_dates_and_plain_numbers_untouched() {
        let text = "El 18-09-2024 el kilo costaba $9.990 y la población era 19.458.310 personas.";
        assert_eq!(scrub(text).0, text);
    }

    #[test]
    fn scrub_is_idempotent() {
        let text = "Contacto: +56 9 8765 4321, ana@ejemplo.cl, 12.345.678-5, 10.0.0.1";
        let (once, _) = scrub(text);
        let (twice, counts) = scrub(&once);
        assert_eq!(once, twice);
        assert_eq!(counts.iter().map(|(_, n)| *n).sum::<usize>(), 0);
    }

    #[test]
    fn pipeline_transform_metadata_and_name_unchanged() {
        let doc = Document::new(
            "1",
            "Contacto: +56 9 8765 4321, ana@ejemplo.cl",
            vec![(
                "source".to_string(),
                crate::json::JsonValue::Str("test".to_string()),
            )],
        );
        let transform = PIIScrubber::new();
        assert_eq!(transform.name(), "pii");
        let (new_doc, counts) = transform.apply(&doc);
        assert_eq!(new_doc.id, doc.id);
        assert_eq!(new_doc.metadata, doc.metadata);
        assert_eq!(new_doc.text, "Contacto: <PHONE>, <EMAIL>");
        let map = counts_map(&counts);
        assert_eq!(map["PHONE"], 1);
        assert_eq!(map["EMAIL"], 1);
        assert_eq!(map["RUT"], 0);
        assert_eq!(map["IP"], 0);
    }
}
