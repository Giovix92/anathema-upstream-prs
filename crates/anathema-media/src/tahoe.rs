//! Tahoe stand-ins without Apple tools: SharedSupport.dmg (UDIF > HFS+ > MobileAsset zip >
//! `AssetData/payloadv2/payload.NNN`, pbzx streams that join into one Apple Archive) is read in
//! one pass, only the paths listed in the manifests are written, and each file is checked
//! against its sha256 in the manifest.
//!
//! Manifests are `<dir>/<name>.sha256` files of `sha256<TAB>path` lines (paths relative to the
//! volume root); the files of `<name>.sha256` end up under `<out>/<name>/<path>`.

use crate::aa::{self, Kind};
use crate::kdk::{hfs::Hfs, pbzx::Pbzx, udif::Udif, xar::Xar};
use crate::plist;
use crate::readat::{FileAt, ReadAt};
use anyhow::{anyhow, bail, Context, Result};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::fs;
use std::io::{self, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

pub(crate) const ASSET_DIR: &str = "com_apple_MobileAsset_MacSoftwareUpdate";
pub(crate) const PAYLOAD_PREFIX: &str = "AssetData/payloadv2/payload.";

#[derive(Debug, Clone, Default)]
pub struct Report {
    pub files: u64,
    pub symlinks: u64,
    pub bytes: u64,
    pub entries: u64,
    /// Wanted paths that occur more than once in the payload (the last one is kept).
    pub repeated: u64,
}

/// `name -> [(sha256, path)]` for every `*.sha256` in `dir`, sorted by name.
pub fn read_manifests(dir: &Path) -> Result<BTreeMap<String, Vec<(String, String)>>> {
    let mut out = BTreeMap::new();
    for ent in fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
        let p = ent?.path();
        if p.extension().and_then(|e| e.to_str()) != Some("sha256") {
            continue;
        }
        let name = p.file_stem().and_then(|s| s.to_str()).ok_or_else(|| anyhow!("bad manifest name {}", p.display()))?.to_string();
        let text = fs::read_to_string(&p).with_context(|| format!("reading {}", p.display()))?;
        let mut rows = Vec::new();
        for (i, line) in text.lines().enumerate().filter(|(_, l)| !l.is_empty()) {
            let (h, path) = line.split_once('\t').ok_or_else(|| anyhow!("{}:{}: not `sha256<TAB>path`", p.display(), i + 1))?;
            if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
                bail!("{}:{}: bad sha256", p.display(), i + 1);
            }
            if path.is_empty() || path.starts_with('/') || path.split('/').any(|c| c.is_empty() || c == "." || c == "..") {
                bail!("{}:{}: unacceptable path {path:?}", p.display(), i + 1);
            }
            rows.push((h.to_ascii_lowercase(), path.to_string()));
        }
        out.insert(name, rows);
    }
    if out.is_empty() {
        bail!("no *.sha256 manifests in {}", dir.display());
    }
    Ok(out)
}

/// A byte range of a shared reader.
struct OwnedSection {
    inner: Arc<dyn ReadAt + Send + Sync>,
    start: u64,
    size: u64,
}

impl ReadAt for OwnedSection {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.size {
            return Ok(0);
        }
        let n = buf.len().min((self.size - offset) as usize);
        self.inner.read_at(self.start + offset, &mut buf[..n])
    }
    fn len(&self) -> u64 {
        self.size
    }
}

/// Sequential reader over a byte range of a shared reader.
pub(crate) struct ArcCursor {
    pub(crate) r: Arc<dyn ReadAt + Send + Sync>,
    pub(crate) pos: u64,
    pub(crate) end: u64,
}

impl Read for ArcCursor {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = buf.len().min((self.end - self.pos.min(self.end)) as usize);
        if n == 0 {
            return Ok(0);
        }
        let got = self.r.read_at(self.pos, &mut buf[..n])?;
        if got == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "update zip truncated"));
        }
        self.pos += got as u64;
        Ok(got)
    }
}

/// SharedSupport.dmg as a UDIF reader. `src` is the dmg, `InstallAssistant.pkg` (a xar holding
/// the dmg) or an `Install macOS ... .app`.
pub(crate) fn open_dmg(src: &Path) -> Result<Udif> {
    let is_ext = |e: &str| src.extension().and_then(|x| x.to_str()).is_some_and(|x| x.eq_ignore_ascii_case(e));
    let r: Arc<dyn ReadAt + Send + Sync> = if src.is_dir() && is_ext("app") {
        let p = src.join("Contents/SharedSupport/SharedSupport.dmg");
        Arc::new(FileAt::open(&p).with_context(|| format!("opening {}", p.display()))?)
    } else if is_ext("pkg") {
        let pkg: Arc<dyn ReadAt + Send + Sync> = Arc::new(FileAt::open(src).with_context(|| format!("opening {}", src.display()))?);
        let xar = Xar::open(pkg.clone()).context("reading the package")?;
        let name = xar.paths().find(|p| *p == "SharedSupport.dmg" || p.ends_with("/SharedSupport.dmg")).ok_or_else(|| anyhow!("no SharedSupport.dmg in the package"))?.to_string();
        let f = xar.file(&name)?;
        if f.encoding != "application/octet-stream" {
            bail!("SharedSupport.dmg is stored as {} in the package, not supported", f.encoding);
        }
        if f.offset.checked_add(f.length).is_none_or(|e| e > pkg.len()) {
            bail!("SharedSupport.dmg runs past the end of the package");
        }
        Arc::new(OwnedSection { inner: pkg, start: f.offset, size: f.length })
    } else {
        Arc::new(FileAt::open(src).with_context(|| format!("opening {}", src.display()))?)
    };
    Udif::open(r).context("reading the dmg")
}

/// The payload streams joined end to end, each decoded by its own pbzx worker pool.
pub(crate) struct Chain {
    pub(crate) pending: VecDeque<(String, Box<dyn Read + Send>)>,
    pub(crate) total: usize,
    pub(crate) cur: Option<Pbzx>,
    pub(crate) threads: usize,
    pub(crate) done: u64,
    pub(crate) consumed: Arc<AtomicU64>,
}

impl Read for Chain {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if self.cur.is_none() {
                let Some((name, r)) = self.pending.pop_front() else { return Ok(0) };
                eprintln!("\r{name} ({}/{})                    ", self.total - self.pending.len(), self.total);
                self.cur = Some(Pbzx::new(r, self.threads).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{name}: {e:#}")))?);
            }
            let cur = self.cur.as_mut().unwrap();
            let n = cur.read(buf)?;
            let c = cur.consumed().load(Ordering::Relaxed);
            if n == 0 {
                self.done += c;
                self.cur = None;
                self.consumed.store(self.done, Ordering::Relaxed);
                continue;
            }
            self.consumed.store(self.done + c, Ordering::Relaxed);
            return Ok(n);
        }
    }
}

#[cfg(unix)]
mod fsops {
    use anyhow::{Context, Result};
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    pub fn set_mode(p: &Path, mode: u32) -> Result<()> {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode & 0o7777)).with_context(|| format!("chmod {}", p.display()))
    }
    pub fn symlink(target: &str, p: &Path) -> Result<()> {
        std::os::unix::fs::symlink(target, p).with_context(|| format!("symlink {}", p.display()))
    }
    pub fn chown(p: &Path, uid: Option<u32>, gid: Option<u32>, link: bool) -> Result<()> {
        let r = if link { std::os::unix::fs::lchown(p, uid, gid) } else { std::os::unix::fs::chown(p, uid, gid) };
        r.with_context(|| format!("chown {}", p.display()))
    }
    pub fn is_root() -> bool {
        std::process::Command::new("id").arg("-u").output().map(|o| o.stdout.trim_ascii() == b"0").unwrap_or(false)
    }
}

#[cfg(not(unix))]
mod fsops {
    use anyhow::{bail, Result};
    use std::path::Path;

    pub fn set_mode(_: &Path, _: u32) -> Result<()> {
        Ok(())
    }
    pub fn symlink(_: &str, p: &Path) -> Result<()> {
        bail!("cannot create the symlink {} on this platform", p.display())
    }
    pub fn chown(_: &Path, _: Option<u32>, _: Option<u32>, _: bool) -> Result<()> {
        Ok(())
    }
    pub fn is_root() -> bool {
        false
    }
}

struct Want {
    hash: String,
    /// Indexes into the manifest names.
    sets: Vec<usize>,
}

fn sha256_file(p: &Path) -> io::Result<String> {
    crate::hash::sha256_reader(fs::File::open(p)?, &mut |_| {})
}

/// Writes the wanted files of the installer at `src` under `out/<manifest name>/`, then checks
/// every manifest entry against the disk. `out` must not exist or be empty. `progress` gets
/// (compressed payload bytes read, payload size).
pub fn extract(src: &Path, manifest_dir: &Path, out: &Path, expect_build: Option<&str>, progress: &mut dyn FnMut(u64, u64)) -> Result<Report> {
    let manifests = read_manifests(manifest_dir)?;
    let names: Vec<&String> = manifests.keys().collect();
    let mut wanted: HashMap<&str, Want> = HashMap::new();
    for (i, (_, rows)) in manifests.iter().enumerate() {
        for (h, p) in rows {
            let w = wanted.entry(p.as_str()).or_insert_with(|| Want { hash: h.clone(), sets: Vec::new() });
            if w.hash != *h {
                bail!("{p} has two different sha256 in the manifests");
            }
            w.sets.push(i);
        }
    }
    let mut ancestors: BTreeSet<&str> = BTreeSet::new();
    for p in wanted.keys() {
        for (i, _) in p.match_indices('/') {
            ancestors.insert(&p[..i]);
        }
    }
    if out.exists() && fs::read_dir(out).with_context(|| format!("reading {}", out.display()))?.next().is_some() {
        bail!("{} is not empty; tahoe-extract needs a new folder", out.display());
    }

    let udif = open_dmg(src)?;
    let part: Arc<dyn ReadAt + Send + Sync> = Arc::new(udif.open_partition(udif.find_hfs()?)?);
    let hfs = Hfs::open(part).context("reading the dmg's HFS+ volume")?;
    if let Some(build) = expect_build {
        let x = hfs.open_file(&format!("{ASSET_DIR}/{ASSET_DIR}.xml")).context("reading the asset catalog")?;
        let text = String::from_utf8(x.read_vec(0, x.len() as usize)?).context("asset catalog is not utf-8")?;
        let doc = plist::parse(&text)?;
        let mut builds: Vec<String> = doc.get("Assets").and_then(plist::Value::as_array).unwrap_or(&[]).iter().map(|a| a.get("Build").and_then(plist::Value::as_str).unwrap_or("?").to_string()).collect();
        builds.sort();
        builds.dedup();
        eprintln!("installer build(s): {}", builds.join(" "));
        if !builds.iter().any(|b| b == build) {
            bail!("this installer is build {}, the manifests are for {build}", builds.join(" "));
        }
    }
    let zip_name = hfs
        .list_dir(ASSET_DIR)?
        .into_iter()
        .filter(|(n, _)| n.ends_with(".zip"))
        .max_by_key(|(_, s)| s.unwrap_or(0))
        .map(|(n, _)| n)
        .ok_or_else(|| anyhow!("no update zip in {ASSET_DIR}"))?;
    let zip_file: Arc<dyn ReadAt + Send + Sync> = Arc::new(hfs.open_file(&format!("{ASSET_DIR}/{zip_name}"))?);
    let zip = crate::zip::Zip::open(&*zip_file).with_context(|| format!("reading {zip_name}"))?;
    let mut payloads: Vec<&crate::zip::Entry> = zip.entries.iter().filter(|e| e.name.strip_prefix(PAYLOAD_PREFIX).is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))).collect();
    payloads.sort_by(|a, b| a.name.cmp(&b.name));
    if payloads.is_empty() {
        bail!("no {PAYLOAD_PREFIX}NNN in {zip_name}");
    }
    let total: u64 = payloads.iter().map(|e| e.csize).sum();
    eprintln!("extracting {} files from {zip_name}: {} payload files, {:.1} GB", wanted.len(), payloads.len(), total as f64 / 1e9);
    let mut pending = VecDeque::new();
    for e in &payloads {
        let start = zip.data_offset(e)?;
        let raw = BufReader::with_capacity(4 << 20, ArcCursor { r: zip_file.clone(), pos: start, end: start + e.csize });
        let r: Box<dyn Read + Send> = match e.method {
            0 => Box::new(raw),
            8 => Box::new(flate2::read::DeflateDecoder::new(raw)),
            m => bail!("unsupported zip method {m} for {}", e.name),
        };
        pending.push_back((e.name.clone(), r));
    }
    let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4).min(8);
    let consumed = Arc::new(AtomicU64::new(0));
    let chain = Chain { total: pending.len(), pending, cur: None, threads, done: 0, consumed: consumed.clone() };

    let root = fsops::is_root();
    // Not as root, the owner always keeps read/write (and search on folders), or a 0111 file (visudo)
    // could not be read back, nor the tree deleted. As root the payload's bits are written as they are.
    let keep_ours = |mode: u32, own: u32| if root { mode } else { mode | own };
    let mut report = Report::default();
    let mut dirs: Vec<(usize, String, Option<u32>, Option<u32>, Option<u32>)> = Vec::new();
    let mut seen: HashMap<String, u32> = HashMap::new();
    for n in &names {
        fs::create_dir_all(out.join(n)).with_context(|| format!("creating {}", out.join(n).display()))?;
    }
    report.entries = aa::for_each(chain, |e, r| {
        progress(consumed.load(Ordering::Relaxed), total);
        let path = e.path.trim_start_matches("./").trim_start_matches('/');
        if e.kind == Kind::Dir && ancestors.contains(path) {
            dirs.push((path.matches('/').count(), path.to_string(), e.mode, e.uid, e.gid));
            return Ok(());
        }
        let Some(w) = wanted.get(path) else { return Ok(()) };
        let count = seen.entry(path.to_string()).or_insert(0);
        *count += 1;
        if *count == 2 {
            report.repeated += 1;
        }
        let dests: Vec<PathBuf> = w.sets.iter().map(|&i| out.join(names[i]).join(path)).collect();
        for d in &dests {
            fs::create_dir_all(d.parent().unwrap()).with_context(|| format!("creating the folder of {}", d.display()))?;
        }
        let own = |p: &Path, link: bool| -> Result<()> {
            if root && (e.uid.is_some() || e.gid.is_some()) {
                fsops::chown(p, e.uid, e.gid, link)?;
            }
            Ok(())
        };
        match e.kind {
            Kind::File => {
                let first = &dests[0];
                let tmp = first.with_extension("anathema-tmp");
                let mut wr = io::BufWriter::new(fs::File::create(&tmp).with_context(|| format!("creating {}", tmp.display()))?);
                let n = io::copy(r, &mut wr).with_context(|| path.to_string())?;
                wr.flush()?;
                drop(wr);
                if n != e.data_len {
                    bail!("{path}: wrote {n} of {} bytes", e.data_len);
                }
                own(&tmp, false)?;
                if let Some(m) = e.mode {
                    fsops::set_mode(&tmp, keep_ours(m, 0o600))?;
                }
                fs::rename(&tmp, first).with_context(|| format!("renaming {}", tmp.display()))?;
                for d in &dests[1..] {
                    fs::copy(first, d).with_context(|| format!("copying to {}", d.display()))?;
                    own(d, false)?;
                    if let Some(m) = e.mode {
                        fsops::set_mode(d, keep_ours(m, 0o600))?;
                    }
                }
                report.files += 1;
                report.bytes += n;
            }
            Kind::Symlink => {
                let target = e.link.as_deref().ok_or_else(|| anyhow!("{path}: symlink without a target"))?;
                for d in &dests {
                    if d.symlink_metadata().is_ok() {
                        fs::remove_file(d)?;
                    }
                    fsops::symlink(target, d)?;
                    own(d, true)?;
                }
                report.symlinks += 1;
            }
            k => bail!("{path} is {k:?} in the payload, the manifests expect a file"),
        }
        Ok(())
    })?;
    progress(total, total);
    eprintln!();

    // folders the files sit in get their modes (and owners as root), deepest first
    dirs.sort_by(|a, b| b.0.cmp(&a.0));
    for (_, d, mode, uid, gid) in &dirs {
        for n in &names {
            let p = out.join(n).join(d);
            if p.is_dir() {
                if root && (uid.is_some() || gid.is_some()) {
                    fsops::chown(&p, *uid, *gid, false)?;
                }
                if let Some(m) = mode {
                    fsops::set_mode(&p, keep_ours(*m, 0o700))?;
                }
            }
        }
    }

    // like `shasum -c`: every manifest entry read back from the disk
    let mut bad: Vec<String> = Vec::new();
    for (name, rows) in &manifests {
        for (h, p) in rows {
            let f = out.join(name).join(p);
            match sha256_file(&f) {
                Ok(got) if got == *h => {}
                Ok(got) => bad.push(format!("{name}: {p}: sha256 {got}, manifest says {h}")),
                Err(e) if !seen.contains_key(p.as_str()) => bad.push(format!("{name}: {p}: not in the payload ({e})")),
                Err(e) => bad.push(format!("{name}: {p}: {e}")),
            }
        }
    }
    if !bad.is_empty() {
        let shown = bad.iter().take(20).cloned().collect::<Vec<_>>().join("\n  ");
        bail!("{} of {} manifest files are missing or differ:\n  {shown}", bad.len(), manifests.values().map(Vec::len).sum::<usize>());
    }
    Ok(report)
}

const BASESYSTEM_MEMBER: &str = "AssetData/payloadv2/basesystem_patches/x86_64BaseSystem.dmg";

struct Sha1Tee<W: Write>(W, sha1::Sha1);

impl<W: Write> Write for Sha1Tee<W> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        let n = self.0.write(b)?;
        sha1::Digest::update(&mut self.1, &b[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

/// The x86_64 recovery base system of the installer at `src`: the update zip carries it as
/// `x86_64BaseSystem.dmg`, a full `BXDIFF50` patch (60 byte header, then a pbzx stream whose
/// output is a UDIF dmg of the whole disk, GPT plus one Apple_APFS partition). The partition is
/// written to `out` as a raw APFS container, exactly as Apple ships it. The intermediate dmg
/// (1.5 GB) goes to `<out>.dmg.part` and is removed. Returns the container size.
pub fn basesystem_extract(src: &Path, out: &Path, expect_build: Option<&str>, progress: &mut dyn FnMut(u64, u64)) -> Result<u64> {
    let udif = open_dmg(src)?;
    let part: Arc<dyn ReadAt + Send + Sync> = Arc::new(udif.open_partition(udif.find_hfs()?)?);
    let hfs = Hfs::open(part).context("reading the dmg's HFS+ volume")?;
    if let Some(build) = expect_build {
        let x = hfs.open_file(&format!("{ASSET_DIR}/{ASSET_DIR}.xml")).context("reading the asset catalog")?;
        let text = String::from_utf8(x.read_vec(0, x.len() as usize)?).context("asset catalog is not utf-8")?;
        let doc = plist::parse(&text)?;
        let has = doc.get("Assets").and_then(plist::Value::as_array).unwrap_or(&[]).iter().any(|a| a.get("Build").and_then(plist::Value::as_str) == Some(build));
        if !has {
            bail!("this installer is not build {build}");
        }
    }
    let zip_name = hfs
        .list_dir(ASSET_DIR)?
        .into_iter()
        .filter(|(n, _)| n.ends_with(".zip"))
        .max_by_key(|(_, s)| s.unwrap_or(0))
        .map(|(n, _)| n)
        .ok_or_else(|| anyhow!("no update zip in {ASSET_DIR}"))?;
    let zip_file: Arc<dyn ReadAt + Send + Sync> = Arc::new(hfs.open_file(&format!("{ASSET_DIR}/{zip_name}"))?);
    let zip = crate::zip::Zip::open(&*zip_file).with_context(|| format!("reading {zip_name}"))?;
    let e = zip.find(BASESYSTEM_MEMBER).ok_or_else(|| anyhow!("{BASESYSTEM_MEMBER} is not in {zip_name}"))?.clone();
    let start = zip.data_offset(&e)?;
    let raw = BufReader::with_capacity(4 << 20, ArcCursor { r: zip_file.clone(), pos: start, end: start + e.csize });
    let mut r: Box<dyn Read + Send> = match e.method {
        0 => Box::new(raw),
        8 => Box::new(flate2::read::DeflateDecoder::new(raw)),
        m => bail!("unsupported zip method {m} for {}", e.name),
    };
    // BXDIFF50: magic, u64 new size at 0x10, u64 old size at 0x18 (0 = a full image, no base needed),
    // u64 stream length at 0x20, sha1 of the new image at 0x28, then the pbzx stream at 0x3c
    let mut head = [0u8; 0x3c];
    r.read_exact(&mut head).context("reading the BXDIFF50 header")?;
    if &head[..8] != b"BXDIFF50" {
        bail!("{BASESYSTEM_MEMBER} is not a BXDIFF50 patch");
    }
    let new_size = u64::from_le_bytes(head[0x10..0x18].try_into().unwrap());
    if u64::from_le_bytes(head[0x18..0x20].try_into().unwrap()) != 0 {
        bail!("{BASESYSTEM_MEMBER} is a delta against an older base system, not a full image");
    }
    let want_sha1: [u8; 20] = head[0x28..0x3c].try_into().unwrap();
    let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4).min(8);
    let mut px = Pbzx::new(r, threads)?;
    let consumed = px.consumed();
    let tmp = PathBuf::from(format!("{}.dmg.part", out.display()));
    let result = (|| -> Result<u64> {
        let mut w = Sha1Tee(io::BufWriter::with_capacity(4 << 20, fs::File::create(&tmp).with_context(|| format!("creating {}", tmp.display()))?), <sha1::Sha1 as sha1::Digest>::new());
        let mut buf = vec![0u8; 1 << 20];
        let mut n = 0u64;
        loop {
            let k = px.read(&mut buf)?;
            if k == 0 {
                break;
            }
            w.write_all(&buf[..k])?;
            n += k as u64;
            progress(consumed.load(Ordering::Relaxed), e.csize);
        }
        w.flush()?;
        if n != new_size {
            bail!("the patch decoded to {n} bytes, its header says {new_size}");
        }
        let Sha1Tee(file, hasher) = w;
        drop(file);
        if sha1::Digest::finalize(hasher).as_slice() != want_sha1 {
            bail!("sha1 of the decoded base system differs from the one in the patch header");
        }
        let dmg = Udif::open(Arc::new(FileAt::open(&tmp)?)).context("reading the base system dmg")?;
        let i = dmg.partitions().iter().position(|p| p.name.contains("Apple_APFS")).ok_or_else(|| anyhow!("the base system dmg has no Apple_APFS partition"))?;
        let pr = dmg.open_partition(i)?;
        let mut o = io::BufWriter::with_capacity(4 << 20, fs::File::create(out).with_context(|| format!("creating {}", out.display()))?);
        let total = io::copy(&mut crate::readat::Cursor::new(&pr, 0, dmg.partitions()[i].sectors * 512), &mut o)?;
        o.flush()?;
        Ok(total)
    })();
    let _ = fs::remove_file(&tmp);
    result
}
