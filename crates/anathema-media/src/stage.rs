//! Laying a full Tahoe system down without Apple's installer app.
//!
//! The macOS installer app refuses to run on a PC, so the system payload of the user's own
//! InstallAssistant.pkg is staged for macOS's own `aa` instead. `payload-stage` writes the update
//! zip's `AssetData/payloadv2/payload.NNN` streams, decoded and joined into one Apple Archive, as
//! pieces small enough for FAT32 (which Recovery can mount); Recovery then runs
//! `cat payload.aa.* | aa extract -d <APFS volume>`, so owners, modes, flags, xattrs and hard links
//! are written by Apple's own code. `zip-ls` and `zip-member` get at the rest of the update zip
//! (cryptexes, data payload) by name.

use crate::aa::{self, Kind};
use crate::kdk::{hfs::Hfs, pbzx::Pbzx};
use crate::readat::ReadAt;
use crate::tahoe::{open_dmg, ArcCursor, Chain, ASSET_DIR, PAYLOAD_PREFIX};
use anyhow::{anyhow, bail, Context, Result};
use md5::{Digest, Md5};
use std::collections::VecDeque;
use std::fs;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// The installer's update zip: its reader and file name.
fn update_zip(src: &Path) -> Result<(Arc<dyn ReadAt + Send + Sync>, String, Vec<String>)> {
    let udif = open_dmg(src)?;
    let part: Arc<dyn ReadAt + Send + Sync> = Arc::new(udif.open_partition(udif.find_hfs()?)?);
    let hfs = Hfs::open(part).context("reading the dmg's HFS+ volume")?;
    let x = hfs.open_file(&format!("{ASSET_DIR}/{ASSET_DIR}.xml")).context("reading the asset catalog")?;
    let text = String::from_utf8(x.read_vec(0, x.len() as usize)?).context("asset catalog is not utf-8")?;
    let doc = crate::plist::parse(&text)?;
    let mut builds: Vec<String> = doc
        .get("Assets")
        .and_then(crate::plist::Value::as_array)
        .unwrap_or(&[])
        .iter()
        .map(|a| a.get("Build").and_then(crate::plist::Value::as_str).unwrap_or("?").to_string())
        .collect();
    builds.sort();
    builds.dedup();
    let zip_name = hfs
        .list_dir(ASSET_DIR)?
        .into_iter()
        .filter(|(n, _)| n.ends_with(".zip"))
        .max_by_key(|(_, s)| s.unwrap_or(0))
        .map(|(n, _)| n)
        .ok_or_else(|| anyhow!("no update zip in {ASSET_DIR}"))?;
    let zip_file: Arc<dyn ReadAt + Send + Sync> = Arc::new(hfs.open_file(&format!("{ASSET_DIR}/{zip_name}"))?);
    Ok((zip_file, zip_name, builds))
}

fn member_reader(zip_file: &Arc<dyn ReadAt + Send + Sync>, zip: &crate::zip::Zip, e: &crate::zip::Entry) -> Result<Box<dyn Read + Send>> {
    let start = zip.data_offset(e)?;
    let raw = BufReader::with_capacity(4 << 20, ArcCursor { r: zip_file.clone(), pos: start, end: start + e.csize });
    Ok(match e.method {
        0 => Box::new(raw),
        8 => Box::new(flate2::read::DeflateDecoder::new(raw)),
        m => bail!("unsupported zip method {m} for {}", e.name),
    })
}

pub struct ZipListing {
    pub builds: Vec<String>,
    pub zip_name: String,
    /// name, compressed size, size
    pub members: Vec<(String, u64, u64)>,
}

pub fn zip_ls(src: &Path) -> Result<ZipListing> {
    let (zip_file, zip_name, builds) = update_zip(src)?;
    let zip = crate::zip::Zip::open(&*zip_file).with_context(|| format!("reading {zip_name}"))?;
    let members = zip.entries.iter().map(|e| (e.name.clone(), e.csize, e.size)).collect();
    Ok(ZipListing { builds, zip_name, members })
}

/// Copies one member of the update zip to `out`. With `bx`, a member that is a full `BXDIFF50`
/// patch (no base image) is decoded and its sha1 checked, so `out` is the image it patches to.
pub fn zip_member(src: &Path, member: &str, out: &Path, bx: bool, progress: &mut dyn FnMut(u64, u64)) -> Result<u64> {
    let (zip_file, zip_name, _) = update_zip(src)?;
    let zip = crate::zip::Zip::open(&*zip_file).with_context(|| format!("reading {zip_name}"))?;
    let e = zip.find(member).ok_or_else(|| anyhow!("{member} is not in {zip_name}"))?.clone();
    let mut r = member_reader(&zip_file, &zip, &e)?;
    let tmp = PathBuf::from(format!("{}.part", out.display()));
    let mut w = BufWriter::with_capacity(4 << 20, fs::File::create(&tmp).with_context(|| format!("creating {}", tmp.display()))?);
    let mut buf = vec![0u8; 1 << 20];
    let mut n = 0u64;
    if !bx {
        loop {
            let k = r.read(&mut buf)?;
            if k == 0 {
                break;
            }
            w.write_all(&buf[..k])?;
            n += k as u64;
            progress(n, e.size);
        }
        if n != e.size {
            bail!("{member}: copied {n} bytes, the zip says {}", e.size);
        }
    } else {
        let mut head = [0u8; 0x3c];
        r.read_exact(&mut head).context("reading the BXDIFF50 header")?;
        if &head[..8] != b"BXDIFF50" {
            bail!("{member} is not a BXDIFF50 patch");
        }
        let new_size = u64::from_le_bytes(head[0x10..0x18].try_into().unwrap());
        if u64::from_le_bytes(head[0x18..0x20].try_into().unwrap()) != 0 {
            bail!("{member} is a delta against an older image, not a full image");
        }
        let want_sha1: [u8; 20] = head[0x28..0x3c].try_into().unwrap();
        let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4).min(8);
        let mut px = Pbzx::new(r, threads)?;
        let consumed = px.consumed();
        let mut h = <sha1::Sha1 as sha1::Digest>::new();
        loop {
            let k = px.read(&mut buf)?;
            if k == 0 {
                break;
            }
            w.write_all(&buf[..k])?;
            sha1::Digest::update(&mut h, &buf[..k]);
            n += k as u64;
            progress(consumed.load(Ordering::Relaxed), e.csize);
        }
        if n != new_size {
            bail!("{member} decoded to {n} bytes, its header says {new_size}");
        }
        if sha1::Digest::finalize(h).as_slice() != want_sha1 {
            bail!("sha1 of the decoded {member} differs from the one in the patch header");
        }
    }
    w.flush()?;
    drop(w);
    fs::rename(&tmp, out).with_context(|| format!("renaming {}", tmp.display()))?;
    Ok(n)
}

/// Writes a byte stream as `<prefix>.000`, `.001`, ... of at most `piece` bytes each and keeps
/// their md5s.
struct Pieces {
    dir: PathBuf,
    prefix: String,
    piece: u64,
    cur: Option<(BufWriter<fs::File>, Md5, u64)>,
    done: Vec<(String, u64, String)>,
}

impl Pieces {
    fn name(&self, i: usize) -> String {
        format!("{}.{:03}", self.prefix, i)
    }
    fn close(&mut self) -> io::Result<()> {
        if let Some((mut w, h, n)) = self.cur.take() {
            w.flush()?;
            let name = self.name(self.done.len());
            let hex: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
            self.done.push((name, n, hex));
        }
        Ok(())
    }
}

impl Write for Pieces {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        if b.is_empty() {
            return Ok(0);
        }
        if self.cur.as_ref().is_some_and(|c| c.2 == self.piece) {
            self.close()?;
        }
        if self.cur.is_none() {
            let p = self.dir.join(self.name(self.done.len()));
            self.cur = Some((BufWriter::with_capacity(8 << 20, fs::File::create(p)?), Md5::new(), 0));
        }
        let c = self.cur.as_mut().unwrap();
        let k = b.len().min((self.piece - c.2) as usize);
        c.0.write_all(&b[..k])?;
        c.1.update(&b[..k]);
        c.2 += k as u64;
        Ok(k)
    }
    fn flush(&mut self) -> io::Result<()> {
        match self.cur.as_mut() {
            Some(c) => c.0.flush(),
            None => Ok(()),
        }
    }
}

/// Everything read through it is also written to `w`.
struct Tee<R, W> {
    r: R,
    w: W,
}

impl<R: Read, W: Write> Read for Tee<R, W> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.r.read(buf)?;
        self.w.write_all(&buf[..n])?;
        Ok(n)
    }
}

#[derive(Default)]
pub struct StageReport {
    pub builds: Vec<String>,
    pub entries: u64,
    pub files: u64,
    pub file_bytes: u64,
    pub archive_bytes: u64,
    pub pieces: Vec<(String, u64, String)>,
}

fn kind_char(k: Kind) -> char {
    match k {
        Kind::File => 'F',
        Kind::Dir => 'D',
        Kind::Symlink => 'L',
        Kind::Fifo => 'P',
        Kind::CharDev => 'C',
        Kind::BlockDev => 'B',
        Kind::Socket => 'S',
        Kind::Whiteout => 'W',
        Kind::Metadata => 'M',
        Kind::Other(_) => '?',
    }
}

/// Stages the installer's system payload in `out` (which must be empty or new): the joined,
/// decoded Apple Archive as `payload.aa.NNN` pieces of at most `piece` bytes, `md5.txt` (one
/// `md5 name` line per piece, the format `md5 -r` prints), and `index.tsv` (kind, mode, uid,
/// gid, size, path, link target) for every archive entry. The archive is parsed while it is
/// written, so a stream that does not decode as a whole Apple Archive fails here, not in Recovery.
pub fn payload_stage(src: &Path, out: &Path, piece: u64, progress: &mut dyn FnMut(u64, u64)) -> Result<StageReport> {
    if piece < (1 << 20) {
        bail!("pieces of {piece} bytes are too small");
    }
    if out.exists() && fs::read_dir(out).with_context(|| format!("reading {}", out.display()))?.next().is_some() {
        bail!("{} is not empty; payload-stage needs a new folder", out.display());
    }
    fs::create_dir_all(out).with_context(|| format!("creating {}", out.display()))?;
    let (zip_file, zip_name, builds) = update_zip(src)?;
    let zip = crate::zip::Zip::open(&*zip_file).with_context(|| format!("reading {zip_name}"))?;
    let mut payloads: Vec<&crate::zip::Entry> = zip
        .entries
        .iter()
        .filter(|e| e.name.strip_prefix(PAYLOAD_PREFIX).is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())))
        .collect();
    payloads.sort_by(|a, b| a.name.cmp(&b.name));
    if payloads.is_empty() {
        bail!("no {PAYLOAD_PREFIX}NNN in {zip_name}");
    }
    let total: u64 = payloads.iter().map(|e| e.csize).sum();
    eprintln!("installer build(s) {}: {} payload files in {zip_name}, {:.1} GB compressed", builds.join(" "), payloads.len(), total as f64 / 1e9);
    let mut pending = VecDeque::new();
    for e in &payloads {
        pending.push_back((e.name.clone(), member_reader(&zip_file, &zip, e)?));
    }
    let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4).min(8);
    let consumed = Arc::new(AtomicU64::new(0));
    let chain = Chain { total: pending.len(), pending, cur: None, threads, done: 0, consumed: consumed.clone() };
    let mut report = stage_archive(chain, out, piece, &mut || progress(consumed.load(Ordering::Relaxed), total))?;
    report.builds = builds;
    progress(total, total);
    Ok(report)
}

/// The part of `payload_stage` after the payload is decoded: `r` is an Apple Archive stream.
pub fn stage_archive<R: Read>(r: R, out: &Path, piece: u64, tick: &mut dyn FnMut()) -> Result<StageReport> {
    let pieces = Pieces { dir: out.to_path_buf(), prefix: "payload.aa".into(), piece, cur: None, done: Vec::new() };
    let mut tee = Tee { r, w: pieces };
    let mut index = BufWriter::new(fs::File::create(out.join("index.tsv"))?);
    let mut report = StageReport::default();
    {
        let mut rd = aa::Reader::new(&mut tee);
        while let Some(e) = rd.next_entry()? {
            tick();
            let opt = |v: Option<u32>, octal: bool| v.map(|x| if octal { format!("{x:o}") } else { x.to_string() }).unwrap_or_else(|| "-".into());
            writeln!(
                index,
                "{}	{}	{}	{}	{}	{}	{}",
                kind_char(e.kind),
                opt(e.mode, true),
                opt(e.uid, false),
                opt(e.gid, false),
                e.data_len,
                e.path,
                e.link.as_deref().unwrap_or("")
            )?;
            if e.kind == Kind::File {
                report.files += 1;
                report.file_bytes += e.data_len;
            }
        }
        report.entries = rd.entries();
    }
    index.flush()?;
    let mut rest = Vec::new();
    tee.read_to_end(&mut rest)?;
    if !rest.is_empty() {
        bail!("{} bytes follow the end of the archive", rest.len());
    }
    let Tee { w: mut pieces, .. } = tee;
    pieces.close()?;
    let mut md = BufWriter::new(fs::File::create(out.join("md5.txt"))?);
    for (name, n, hex) in &pieces.done {
        writeln!(md, "{hex} {name}")?;
        report.archive_bytes += n;
    }
    md.flush()?;
    report.pieces = pieces.done;
    Ok(report)
}
