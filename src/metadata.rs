use crate::error::AppError;
use quick_xml::{events::Event, Reader};
use sha2::{Digest, Sha256};
use std::{fs::File, io::Read, path::Path};

#[derive(Default)]
pub struct Metadata {
    pub title: String,
    pub author: String,
    pub description: String,
    pub format: String,
    pub page_count: Option<i64>,
    pub cover_bytes: Option<Vec<u8>>,
    pub cover_mime: String,
    pub hash: String,
    pub size: u64,
    pub warning: String,
}

pub fn normalized_format(filename: &str) -> String {
    match filename
        .rsplit('.')
        .next()
        .unwrap_or("")
        .to_lowercase()
        .as_str()
    {
        "markdown" | "md" => "md".into(),
        "epub" => "epub".into(),
        "pdf" => "pdf".into(),
        _ => "txt".into(),
    }
}

pub fn cover_ext(mime: &str) -> &'static str {
    match mime {
        "image/png" => "png",
        "image/webp" => "webp",
        _ => "jpg",
    }
}

pub fn is_allowed_cover_mime(mime: &str) -> bool {
    matches!(mime, "image/png" | "image/jpeg" | "image/webp")
}

pub fn detect_raster_cover_mime(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() >= 8 && bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        return Some("image/png");
    }
    if bytes.len() >= 3 && bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Some("image/jpeg");
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some("image/webp");
    }
    None
}

pub fn inspect(path: &Path, filename: &str) -> Result<Metadata, AppError> {
    let (hash, size) = hash_file(path)?;
    inspect_with_hash(path, filename, hash, size)
}

pub fn inspect_with_hash(
    path: &Path,
    filename: &str,
    hash: String,
    size: u64,
) -> Result<Metadata, AppError> {
    let format = normalized_format(filename);
    let mut result = Metadata {
        title: Path::new(filename)
            .file_stem()
            .unwrap_or_default()
            .to_string_lossy()
            .into(),
        format: format.clone(),
        hash,
        size,
        ..Default::default()
    };

    let parsed = match format.as_str() {
        "epub" => epub(path, &mut result),
        "pdf" => pdf(path, &mut result),
        _ => Ok(()),
    };
    if let Err(e) = parsed {
        result.warning = format!("Metadata: {e}");
    }
    result.title = result.title.trim().chars().take(1000).collect();
    result.author = result.author.trim().chars().take(1000).collect();
    result.description = result.description.trim().chars().take(4000).collect();
    if result.title.is_empty() {
        result.title = filename.chars().take(1000).collect();
    }
    Ok(result)
}

pub fn hash_file(path: &Path) -> Result<(String, u64), AppError> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0; 65536];
    let mut size = 0;
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hasher.update(&buffer[..n]);
        size += n as u64;
    }
    Ok((format!("{:x}", hasher.finalize()), size))
}

fn epub(path: &Path, result: &mut Metadata) -> Result<(), Box<dyn std::error::Error>> {
    let mut zip = zip::ZipArchive::new(File::open(path)?)?;
    fn read(
        zip: &mut zip::ZipArchive<File>,
        name: &str,
        limit: u64,
    ) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let file = zip.by_name(name)?;
        if file.size() > limit {
            return Err("EPUB resource too large".into());
        }
        let mut data = Vec::new();
        file.take(limit + 1).read_to_end(&mut data)?;
        if data.len() as u64 > limit {
            return Err("EPUB resource too large".into());
        }
        Ok(data)
    }
    fn attributes(e: &quick_xml::events::BytesStart<'_>) -> Vec<(String, String)> {
        e.attributes()
            .filter_map(Result::ok)
            .filter_map(|a| {
                Some((
                    String::from_utf8_lossy(a.key.as_ref()).into(),
                    a.unescape_value().ok()?.into_owned(),
                ))
            })
            .collect()
    }

    let container = read(&mut zip, "META-INF/container.xml", 1_000_000)?;
    let mut reader = Reader::from_reader(container.as_slice());
    let mut package = None;
    loop {
        match reader.read_event()? {
            Event::Start(e) | Event::Empty(e) if e.local_name().as_ref() == b"rootfile" => {
                package = attributes(&e)
                    .into_iter()
                    .find(|(k, _)| k == "full-path")
                    .map(|(_, v)| v);
            }
            Event::Eof => break,
            _ => {}
        }
    }

    let package = package.ok_or("Missing EPUB package")?;
    let data = read(&mut zip, &package, 2_000_000)?;
    let mut reader = Reader::from_reader(data.as_slice());
    let mut current = String::new();
    let mut title = String::new();
    let mut author = String::new();
    let mut description = String::new();
    let mut cover_id = String::new();
    let mut items = Vec::new();

    loop {
        match reader.read_event()? {
            Event::Start(e) | Event::Empty(e) => {
                current = String::from_utf8_lossy(e.local_name().as_ref()).into();
                let attrs = attributes(&e);
                let attr = |name: &str| {
                    attrs
                        .iter()
                        .find(|(k, _)| k == name)
                        .map(|(_, v)| v.clone())
                        .unwrap_or_default()
                };
                if current == "meta" && attr("name") == "cover" {
                    cover_id = attr("content");
                }
                if current == "item" {
                    items.push((
                        attr("id"),
                        attr("href"),
                        attr("media-type"),
                        attr("properties"),
                    ));
                }
            }
            Event::Text(e) => {
                let value = quick_xml::escape::unescape(&e.decode()?)?.into_owned();
                if current == "title" {
                    title.push_str(&value);
                } else if current == "creator" {
                    author.push_str(&value);
                } else if current == "description" {
                    description.push_str(&value);
                }
            }
            Event::GeneralRef(e) => {
                let reference = format!("&{};", e.decode()?);
                let value = quick_xml::escape::unescape(&reference)?.into_owned();
                if current == "title" {
                    title.push_str(&value);
                } else if current == "creator" {
                    author.push_str(&value);
                } else if current == "description" {
                    description.push_str(&value);
                }
            }
            Event::CData(e) => {
                let value = e.decode()?;
                if current == "title" {
                    title.push_str(&value);
                } else if current == "creator" {
                    author.push_str(&value);
                } else if current == "description" {
                    description.push_str(&value);
                }
            }
            Event::End(_) => current.clear(),
            Event::Eof => break,
            _ => {}
        }
    }

    if !title.trim().is_empty() {
        result.title = title.trim().into();
    }
    result.author = author.trim().into();
    result.description = description.trim().into();

    if let Some((_, href, mime, _)) = items.iter().find(|(id, _, _, props)| {
        props.split_whitespace().any(|p| p == "cover-image")
            || (!cover_id.is_empty() && *id == cover_id)
    }) {
        if is_allowed_cover_mime(mime.as_str()) {
            let base = url::Url::parse(&format!("https://epub.invalid/{package}"))?;
            let resolved = base.join(href)?;
            if resolved.host_str() != Some("epub.invalid") {
                return Err("External cover is not downloaded".into());
            }
            let bytes = read(&mut zip, resolved.path().trim_start_matches('/'), 3_000_000)?;
            if let Some(detected_mime) = detect_raster_cover_mime(&bytes) {
                result.cover_bytes = Some(bytes);
                result.cover_mime = detected_mime.to_owned();
            }
        }
    }
    Ok(())
}

fn pdf(path: &Path, result: &mut Metadata) -> Result<(), Box<dyn std::error::Error>> {
    let doc = lopdf::Document::load(path)?;
    let pages = doc.get_pages();
    if !pages.is_empty() {
        result.page_count = Some(pages.len() as i64);
    }
    if let Ok(info) = doc.trailer.get(b"Info") {
        let object = match info {
            lopdf::Object::Reference(id) => doc.get_object(*id)?,
            other => other,
        };
        if let Ok(dict) = object.as_dict() {
            for (key, target) in [
                (b"Title".as_slice(), &mut result.title),
                (b"Author".as_slice(), &mut result.author),
            ] {
                if let Ok(value) = dict.get(key).and_then(|v| v.as_str()) {
                    let text = if value.starts_with(&[254, 255]) {
                        String::from_utf16_lossy(
                            &value[2..]
                                .as_chunks::<2>()
                                .0
                                .iter()
                                .map(|b| u16::from_be_bytes(*b))
                                .collect::<Vec<_>>(),
                        )
                    } else {
                        String::from_utf8_lossy(value).into_owned()
                    };
                    if !text.trim().is_empty() {
                        *target = text;
                    }
                }
            }
        }
    }
    Ok(())
}
