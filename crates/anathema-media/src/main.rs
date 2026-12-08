use anathema_media::readat::{FileAt, ReadAt};
use anathema_media::{aea, apfs, dsc, download, feed, hash, http, im4p, manifest, stage, tahoe, zip};
use anyhow::{bail, Context, Result};
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};

struct Args {
    pos: Vec<String>,
    opts: Vec<(String, String)>,
}

impl Args {
    fn parse(raw: &[String]) -> Self {
        let mut pos = Vec::new();
        let mut opts = Vec::new();
        let mut i = 0;
        while i < raw.len() {
            if let Some(name) = raw[i].strip_prefix("--") {
                let v = raw.get(i + 1).cloned().unwrap_or_default();
                opts.push((name.to_string(), v));
                i += 2;
            } else {
                pos.push(raw[i].clone());
                i += 1;
            }
        }
        Self { pos, opts }
    }
    fn opt(&self, name: &str) -> Option<&str> {
        self.opts.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }
    fn product(&self) -> &str {
        self.opt("product").unwrap_or(feed::DEFAULT_PRODUCT)
    }
}

fn open_source(s: &str) -> Result<Box<dyn ReadAt>> {
    if s.starts_with("http://") || s.starts_with("https://") {
        Ok(Box::new(http::Remote::open(http::client()?, s)?))
    } else {
        Ok(Box::new(FileAt::open(Path::new(s)).with_context(|| format!("opening {s}"))?))
    }
}

fn resolve_source(a: &Args) -> Result<String> {
    if let Some(s) = a.pos.first() {
        return Ok(s.clone());
    }
    let all = feed::fetch_feed()?;
    let c = feed::pick(&all, a.product(), a.opt("build")).context("no matching restore in the feed")?;
    Ok(c.url.clone())
}

fn out_dir(a: &Args) -> Result<PathBuf> {
    let explicit = a.opt("out").is_some();
    let dir = a.opt("out").map(PathBuf::from).unwrap_or_else(download::default_out);
    download::guard_out(&dir, explicit)?;
    Ok(dir)
}

fn progress(label: &'static str) -> impl FnMut(u64) {
    let mut last = std::time::Instant::now();
    move |n| {
        if last.elapsed() > std::time::Duration::from_secs(2) {
            eprint!("\r{label} {:.2} GB   ", n as f64 / 1e9);
            last = std::time::Instant::now();
        }
    }
}

fn member_bytes(z: &zip::Zip, name: &str) -> Result<Vec<u8>> {
    z.read(name)
}

fn load_manifest(z: &zip::Zip) -> Result<manifest::Manifest> {
    manifest::parse(&member_bytes(z, "BuildManifest.plist")?)
}

fn identity<'a>(m: &'a manifest::Manifest, a: &Args) -> Result<&'a manifest::Identity> {
    let class = match a.opt("class") {
        Some(c) => c.to_string(),
        None => manifest::device_class(a.product())
            .context("unknown device class for product, pass --class")?
            .to_string(),
    };
    m.select(&class, a.opt("variant"))
}

fn pick_volume<'a>(c: &'a apfs::Container, a: &Args) -> Result<apfs::Volume<'a>> {
    let index = match a.opt("volume") {
        Some(v) => v.parse::<usize>()?,
        None => {
            let vols = c.volumes()?;
            vols.iter().find(|v| v.role == 1).or(vols.first()).context("container has no volumes")?.index
        }
    };
    let live = c.open_volume(index)?;
    match a.opt("snapshot") {
        Some("live") => Ok(live),
        Some(x) => live.at_snapshot(x.parse()?),
        None => match live.latest_snapshot()? {
            Some(s) => Ok(s),
            None => Ok(live),
        },
    }
}

struct Sha256Sink(sha2::Sha256);
impl Write for Sha256Sink {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        sha2::Digest::update(&mut self.0, b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn run(args: Vec<String>) -> Result<()> {
    let cmd = args.first().map(String::as_str).unwrap_or("help");
    let a = Args::parse(&args[1.min(args.len())..]);
    match cmd {
        "list" => {
            let all = feed::fetch_feed()?;
            let list = feed::for_product(&all, a.product());
            if list.is_empty() {
                bail!("the feed has no restore for {}", a.product());
            }
            for (i, c) in list.iter().enumerate() {
                println!("{} {} {} {} sha1={}", if i == 0 { "*" } else { " " }, c.version, c.build, c.url, c.sha1);
            }
        }
        "products" => {
            let all = feed::fetch_feed()?;
            let mut p: Vec<_> = all.iter().map(|c| c.product.as_str()).collect();
            p.dedup();
            println!("{}", p.join(" "));
        }
        "resolve" => {
            let all = feed::fetch_feed()?;
            let c = feed::pick(&all, a.product(), a.opt("build")).context("no matching restore")?;
            println!("{}", c.url);
        }
        "download" => {
            let all = feed::fetch_feed()?;
            let c = feed::pick(&all, a.product(), a.opt("build")).context("no matching restore")?;
            let dir = out_dir(&a)?;
            eprintln!("{} {} {} -> {}", c.product, c.version, c.build, dir.display());
            let path = download::download(&c.url, &dir, (!c.sha1.is_empty()).then_some(c.sha1.as_str()))?;
            println!("{}", path.display());
        }
        "kdk" => {
            let sub = a.pos.first().map(String::as_str).unwrap_or("");
            match sub {
                "fetch" => {
                    let build = a.pos.get(1).context("usage: kdk fetch <build> [--out DIR]")?;
                    let k = anathema_media::kdk::pin::by_build(build).with_context(|| format!("no pinned KDK {build}"))?;
                    let dir = a.opt("out").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
                    let target = dir.join(k.url.rsplit('/').next().unwrap());
                    let mut last = std::time::Instant::now();
                    download::download_verified(k.url, &target, k.size, k.sha256, &mut |have, len| {
                        if last.elapsed().as_secs() >= 2 {
                            eprint!("\r{:5.1}%  {:.2} / {:.2} GB   ", have as f64 * 100.0 / len.max(1) as f64, have as f64 / 1e9, len as f64 / 1e9);
                            last = std::time::Instant::now();
                        }
                    })?;
                    eprintln!();
                    println!("{}", target.display());
                }
                "extract" => {
                    let (Some(dmg), Some(out)) = (a.pos.get(1), a.pos.get(2)) else { bail!("usage: kdk extract <dmg> <outdir>") };
                    let mut last = std::time::Instant::now();
                    let r = anathema_media::kdk::extract::extract(Path::new(dmg), Path::new(out), &mut |done, total| {
                        if last.elapsed().as_secs() >= 2 {
                            eprint!("\r{:5.1}%   ", done as f64 * 100.0 / total.max(1) as f64);
                            last = std::time::Instant::now();
                        }
                    })?;
                    eprintln!();
                    println!("{} files, {} bytes, longest path {}", r.files, r.bytes, r.longest_path);
                }
                _ => bail!("usage: kdk fetch <25G342|26C5056a> [--out DIR] | kdk extract <dmg> <outdir>"),
            }
        }
        "ls" => {
            let src = open_source(&resolve_source(&a)?)?;
            let z = zip::Zip::open(&*src)?;
            for e in &z.entries {
                println!("{:>14} {:>14} {}", e.size, e.csize, e.name);
            }
        }
        "manifest" => {
            let src = open_source(&resolve_source(&a)?)?;
            let z = zip::Zip::open(&*src)?;
            let m = load_manifest(&z)?;
            println!("build {} version {}", m.build, m.version);
            println!("products {}", m.products.join(" "));
            let id = identity(&m, &a)?;
            println!("identity class={} variant={} chip={} board={}", id.device_class, id.variant, id.chip, id.board);
            for c in &id.components {
                println!("  {:<28} {}", c.name, c.path);
            }
        }
        "im4p" => {
            let (member, out) = (a.pos.get(1).context("usage: im4p <ipsw> <member> [out]")?, a.pos.get(2));
            let src = open_source(&a.pos[0])?;
            let z = zip::Zip::open(&*src)?;
            let (im, data) = im4p::decode(&member_bytes(&z, member)?)?;
            println!("type {} desc {:?} payload {} bytes -> {} bytes compression {:?}", im.kind, im.desc, im.payload.len(), data.len(), im.compression);
            if let Ok(mo) = im4p::parse_macho(&data) {
                println!("mach-o cpu {:#x} filetype {:#x} ncmds {} fileset entries {}", mo.cpu, mo.filetype, mo.ncmds, mo.entries.len());
                for e in mo.entries.iter().take(8) {
                    println!("  {e}");
                }
            } else if let Ok(t) = im4p::parse_devicetree(&data) {
                let mut s = String::new();
                t.dump(0, &mut s);
                for l in s.lines().take(40) {
                    println!("{l}");
                }
            }
            if let Some(o) = out {
                std::fs::write(o, &data)?;
            }
        }
        "aea-info" => {
            let member = a.pos.get(1).context("usage: aea-info <ipsw> <member>")?;
            let src = open_source(&a.pos[0])?;
            let z = zip::Zip::open(&*src)?;
            let e = z.find(member).context("member not found")?.clone();
            let h = aea::read_header(&mut z.reader(&e)?)?;
            println!("profile {} size {}", h.profile, e.size);
            for (k, v) in &h.fields {
                if v.len() < 200 && v.iter().all(|b| (0x20..0x7f).contains(b)) {
                    println!("  {k} = {}", String::from_utf8_lossy(v));
                } else {
                    println!("  {k} = <{} bytes sha256 {}>", v.len(), &hash::sha256(v)[..16]);
                }
            }
        }
        "decrypt" => {
            let member = a.pos.get(1).context("usage: decrypt <ipsw> <member> --out <file>")?;
            let outp = a.opt("out").context("--out <file> is required")?;
            let src = open_source(&a.pos[0])?;
            let z = zip::Zip::open(&*src)?;
            let e = z.find(member).context("member not found")?.clone();
            let h = aea::read_header(&mut z.reader(&e)?)?;
            let pem = aea::fetch_key_pem(&h)?;
            let key = aea::archive_key(&h, &pem)?;
            let mut out = BufWriter::with_capacity(4 << 20, File::create(outp)?);
            let mut last = std::time::Instant::now();
            let n = aea::decrypt(&key, &mut z.reader(&e)?, &mut out, &mut |w, t| {
                if last.elapsed() > std::time::Duration::from_secs(2) {
                    eprint!("\rdecrypting {:5.1}%", w as f64 * 100.0 / t as f64);
                    last = std::time::Instant::now();
                }
            })?;
            out.flush()?;
            eprintln!();
            println!("{n} bytes -> {outp}");
        }
        "volumes" => {
            let img = a.pos.first().context("usage: volumes <image>")?;
            let c = apfs::Container::open(Box::new(FileAt::open(Path::new(img))?))?;
            println!("block size {} xid {} volumes {}", c.bs, c.xid, c.volume_count());
            for v in c.volumes()? {
                println!("[{}] {:?} role {:#x} incompat {:#x} sealed {} snapshots {}", v.index, v.name, v.role, v.incompat, v.sealed, v.snapshots.len());
                for s in &v.snapshots {
                    println!("      xid {} {:?}", s.xid, s.name);
                }
            }
        }
        "fsls" => {
            let img = a.pos.first().context("usage: fsls <image> [path]")?;
            let c = apfs::Container::open(Box::new(FileAt::open(Path::new(img))?))?;
            let v = pick_volume(&c, &a)?;
            let path = a.pos.get(1).map(String::as_str).unwrap_or("/");
            let ino = v.lookup(path, true)?;
            if ino.is_dir() {
                let mut e = v.list_dir(ino.id)?;
                e.sort_by(|x, y| x.name.cmp(&y.name));
                for d in e {
                    let i = v.inode(d.id)?;
                    println!("{} {:>12} {}", d.kind_char(), i.logical_size(), d.name);
                }
            } else {
                println!("{} {} bytes mode {:o}", path, ino.logical_size(), ino.mode);
            }
        }
        "fsmanifest" => {
            let img = a.pos.first().context("usage: fsmanifest <image> [--volume N] [--snapshot live|XID]")?;
            let c = apfs::Container::open(Box::new(FileAt::open(Path::new(img))?))?;
            let v = pick_volume(&c, &a)?;
            let out = std::io::stdout();
            let mut out = BufWriter::new(out.lock());
            writeln!(out, "path\ttype\tmode\tsize\tsha256_or_target")?;
            let mut stack = vec![(String::new(), 2u64)];
            while let Some((dir, id)) = stack.pop() {
                for d in v.list_dir(id)? {
                    let path = format!("{dir}/{}", d.name);
                    let i = v.inode(d.id)?;
                    if i.is_dir() {
                        writeln!(out, "{path}\td\t{:o}\t0\t", i.mode & 0o7777)?;
                        stack.push((path, d.id));
                    } else if i.is_symlink() {
                        writeln!(out, "{path}\tl\t{:o}\t0\t{}", i.mode & 0o7777, v.readlink(&i).unwrap_or_default())?;
                    } else if i.is_file() {
                        let mut h = Sha256Sink(<sha2::Sha256 as sha2::Digest>::new());
                        match v.write_file(&i, &mut h, &mut |_| {}) {
                            Ok(n) => writeln!(out, "{path}\tf\t{:o}\t{n}\t{}", i.mode & 0o7777, hash::hex(&sha2::Digest::finalize(h.0)))?,
                            Err(e) => {
                                // not decodable here: hash the stored form (decmpfs header + resource fork) so images still compare exactly
                                let mut raw = Sha256Sink(<sha2::Sha256 as sha2::Digest>::new());
                                for x in ["com.apple.decmpfs", "com.apple.ResourceFork"] {
                                    if let Ok(Some(b)) = v.xattr(i.id, x) {
                                        raw.write_all(&b)?;
                                    }
                                }
                                writeln!(out, "{path}\tf\t{:o}\t{}\tRAW:{} ({e:#})", i.mode & 0o7777, i.logical_size(), hash::hex(&sha2::Digest::finalize(raw.0)))?
                            }
                        }
                    } else {
                        writeln!(out, "{path}\t?\t{:o}\t0\t", i.mode)?;
                    }
                }
            }
            out.flush()?;
        }
        "extract" => {
            let img = a.pos.first().context("usage: extract <image> <path> --out <file>")?;
            let path = a.pos.get(1).context("usage: extract <image> <path> --out <file>")?;
            let outp = a.opt("out").context("--out <file> is required")?;
            let c = apfs::Container::open(Box::new(FileAt::open(Path::new(img))?))?;
            let v = pick_volume(&c, &a)?;
            let ino = v.lookup(path, true)?;
            if !ino.is_file() {
                bail!("{path} is not a regular file");
            }
            let mut out = BufWriter::with_capacity(4 << 20, File::create(outp)?);
            let n = v.write_file(&ino, &mut out, &mut progress("extracting"))?;
            out.flush()?;
            eprintln!();
            println!("{n} bytes -> {outp}");
        }
        "prepare" => {
            let src = open_source(&resolve_source(&a)?)?;
            let z = zip::Zip::open(&*src)?;
            let m = load_manifest(&z)?;
            let id = identity(&m, &a)?;
            let dir = out_dir(&a)?.join("images");
            std::fs::create_dir_all(&dir)?;
            for (comp, file) in [("KernelCache", "kernelcache.macho"), ("DeviceTree", "devicetree.bin")] {
                let path = id.path(comp).with_context(|| format!("no {comp} in identity"))?;
                let (_, data) = im4p::decode(&z.read(path)?)?;
                std::fs::write(dir.join(file), &data)?;
                println!("{comp}: {} bytes -> {}", data.len(), dir.join(file).display());
            }
            for (comp, file) in [("OS", "system.img"), ("Cryptex1,SystemOS", "cryptex-system.img"), ("Cryptex1,AppOS", "cryptex-app.img"), ("Cryptex1,RosettaOS", "cryptex-rosetta.img")] {
                let Some(path) = id.path(comp) else { continue };
                let target = dir.join(file);
                if target.exists() {
                    println!("{comp}: {} exists, skipped", target.display());
                    continue;
                }
                let e = z.find(path).with_context(|| format!("{path} missing from the archive"))?.clone();
                let part = dir.join(format!("{file}.part"));
                let mut out = BufWriter::with_capacity(4 << 20, File::create(&part)?);
                if path.ends_with(".aea") {
                    let h = aea::read_header(&mut z.reader(&e)?)?;
                    let key = aea::archive_key(&h, &aea::fetch_key_pem(&h)?)?;
                    let mut last = std::time::Instant::now();
                    aea::decrypt(&key, &mut z.reader(&e)?, &mut out, &mut |w, t| {
                        if last.elapsed() > std::time::Duration::from_secs(2) {
                            eprint!("
{comp}: decrypting {:5.1}%", w as f64 * 100.0 / t as f64);
                            last = std::time::Instant::now();
                        }
                    })?;
                } else {
                    z.copy_to(&e, &mut out, &mut progress("extracting"))?;
                }
                out.flush()?;
                drop(out);
                std::fs::rename(&part, &target)?;
                eprintln!();
                println!("{comp}: -> {}", target.display());
            }
        }
        "dsc-ls" => {
            let dir = a.pos.first().context("usage: dsc-ls <dir> [substring]")?;
            let d = dsc::Dsc::open(Path::new(dir), a.opt("prefix").unwrap_or("dyld_shared_cache_arm64e"))?;
            let needle = a.pos.get(1).map(String::as_str).unwrap_or("");
            for (addr, p) in d.find(needle) {
                println!("{addr:#x} {p}");
            }
        }
        "dsc-text" => {
            let dir = a.pos.first().context("usage: dsc-text <dir> <image substring> --out DIR")?;
            let needle = a.pos.get(1).context("usage: dsc-text <dir> <image substring> --out DIR")?;
            let outd = PathBuf::from(a.opt("out").context("--out DIR is required")?);
            std::fs::create_dir_all(&outd)?;
            let d = dsc::Dsc::open(Path::new(dir), a.opt("prefix").unwrap_or("dyld_shared_cache_arm64e"))?;
            let hit = d.find(needle).into_iter().find(|(_, p)| p.ends_with(needle.as_str())).or_else(|| d.find(needle).into_iter().next()).context("no such image")?;
            let secs = d.sections(hit.0)?;
            let text = secs.iter().find(|s| s.segment == "__TEXT" && s.name == "__text").context("no __text section")?;
            let base = hit.1.rsplit('/').next().unwrap_or("image");
            let bytes = d.read_vm(text.addr, text.size as usize)?;
            std::fs::write(outd.join(format!("{base}.bin")), &bytes)?;
            std::fs::write(outd.join(format!("{base}.addr")), format!("{:#x}
", text.addr))?;
            println!("{} __text {} bytes at {:#x}", hit.1, bytes.len(), text.addr);
        }
        "extract-member" => {
            let member = a.pos.get(1).context("usage: extract-member <ipsw> <member> --out <file>")?;
            let outp = a.opt("out").context("--out <file> is required")?;
            let src = open_source(&a.pos[0])?;
            let z = zip::Zip::open(&*src)?;
            let e = z.find(member).context("member not found")?.clone();
            let mut out = BufWriter::new(File::create(outp)?);
            let n = z.copy_to(&e, &mut out, &mut progress("extracting"))?;
            out.flush()?;
            eprintln!();
            println!("{n} bytes -> {outp}");
        }
        "basesystem-extract" => {
            let usage = "usage: basesystem-extract --dmg <SharedSupport.dmg|InstallAssistant.pkg|Install macOS.app> --out <raw.apfs> [--build 25G342|any]";
            let src = a.opt("dmg").or_else(|| a.opt("src")).context(usage)?;
            let outp = a.opt("out").context(usage)?;
            let build = a.opt("build").unwrap_or("25G342");
            let build = (build != "any").then_some(build);
            let mut last = std::time::Instant::now();
            let n = tahoe::basesystem_extract(Path::new(src), Path::new(outp), build, &mut |n, total| {
                if last.elapsed() > std::time::Duration::from_secs(2) {
                    eprint!("\r{:.2} of {:.2} GB   ", n as f64 / 1e9, total as f64 / 1e9);
                    last = std::time::Instant::now();
                }
            })?;
            eprintln!();
            println!("{n} bytes -> {outp}");
        }
        "zip-ls" => {
            let src = a.opt("dmg").context("usage: zip-ls --dmg <SharedSupport.dmg|InstallAssistant.pkg|Install macOS.app>")?;
            let l = stage::zip_ls(Path::new(src))?;
            println!("build(s) {}, {}", l.builds.join(" "), l.zip_name);
            for (name, csize, size) in &l.members {
                println!("{size:>14} {csize:>14} {name}");
            }
        }
        "zip-member" => {
            let usage = "usage: zip-member --dmg <dmg|pkg|app> --member <name> --out FILE [--bx 1]";
            let src = a.opt("dmg").context(usage)?;
            let member = a.opt("member").context(usage)?;
            let outp = a.opt("out").context(usage)?;
            let bx = a.opt("bx").is_some_and(|v| v == "1");
            let mut last = std::time::Instant::now();
            let n = stage::zip_member(Path::new(src), member, Path::new(outp), bx, &mut |n, total| {
                if last.elapsed() > std::time::Duration::from_secs(2) {
                    eprint!("\r{:.2} of {:.2} GB   ", n as f64 / 1e9, total as f64 / 1e9);
                    last = std::time::Instant::now();
                }
            })?;
            eprintln!();
            println!("{n} bytes -> {outp}");
        }
        "payload-stage" => {
            let usage = "usage: payload-stage --dmg <dmg|pkg|app> --out DIR [--piece-mb 4000]";
            let src = a.opt("dmg").context(usage)?;
            let outd = a.opt("out").context(usage)?;
            let piece: u64 = a.opt("piece-mb").unwrap_or("4000").parse().context(usage)?;
            if piece * 1_000_000 >= 1 << 32 {
                bail!("--piece-mb {piece} does not fit in a FAT32 file (under 4 GiB)");
            }
            let t = std::time::Instant::now();
            let mut last = std::time::Instant::now();
            let r = stage::payload_stage(Path::new(src), Path::new(outd), piece * 1_000_000, &mut |n, total| {
                if last.elapsed() > std::time::Duration::from_secs(2) {
                    eprint!("\r{:.2} of {:.2} GB   ", n as f64 / 1e9, total as f64 / 1e9);
                    last = std::time::Instant::now();
                }
            })?;
            eprintln!();
            println!(
                "build(s) {}: {} entries, {} files, {:.2} GB of file data; archive {:.2} GB in {} pieces, {:.0}s",
                r.builds.join(" "),
                r.entries,
                r.files,
                r.file_bytes as f64 / 1e9,
                r.archive_bytes as f64 / 1e9,
                r.pieces.len(),
                t.elapsed().as_secs_f64()
            );
        }
        "tahoe-extract" => {
            let usage = "usage: tahoe-extract --dmg <SharedSupport.dmg|InstallAssistant.pkg|Install macOS.app> --manifest-dir DIR --out DIR [--build 25G342]";
            let src = a.opt("dmg").or_else(|| a.opt("src")).context(usage)?;
            let mdir = a.opt("manifest-dir").context(usage)?;
            let outd = a.opt("out").context(usage)?;
            let build = a.opt("build").unwrap_or("25G342");
            let build = (build != "any").then_some(build);
            let t = std::time::Instant::now();
            let mut last = std::time::Instant::now();
            let r = tahoe::extract(Path::new(src), Path::new(mdir), Path::new(outd), build, &mut |n, total| {
                if last.elapsed() > std::time::Duration::from_secs(2) {
                    eprint!("\r{:.2} of {:.2} GB   ", n as f64 / 1e9, total as f64 / 1e9);
                    last = std::time::Instant::now();
                }
            })?;
            println!(
                "{} files, {} symlinks, {:.2} GB written from {} archive entries in {:.0}s; sha256 verified against the manifests{}",
                r.files,
                r.symlinks,
                r.bytes as f64 / 1e9,
                r.entries,
                t.elapsed().as_secs_f64(),
                if r.repeated > 0 { format!(" ({} paths occur more than once, the last one is kept)", r.repeated) } else { String::new() }
            );
        }
        _ => {
            eprintln!(
                "usage: anathema-media <command>\n  list [--product P]\n  products\n  resolve [--product P] [--build B]\n  download [--product P] [--build B] [--out DIR]\n  kdk fetch <25G342|26C5056a> [--out DIR]\n  kdk extract <dmg> <outdir>\n  ls [ipsw|url]\n  manifest [ipsw|url] [--product P] [--class C] [--variant V]\n  im4p <ipsw|url> <member> [out]\n  aea-info <ipsw|url> <member>\n  decrypt <ipsw|url> <member> --out FILE\n  extract-member <ipsw|url> <member> --out FILE\n  zip-ls --dmg <dmg|pkg|app>\n  zip-member --dmg <dmg|pkg|app> --member NAME --out FILE [--bx 1]\n  payload-stage --dmg <dmg|pkg|app> --out DIR [--piece-mb 4000]\n  tahoe-extract --dmg <dmg|pkg|app> --manifest-dir DIR --out DIR [--build 25G342|any]\n  basesystem-extract --dmg <dmg|pkg|app> --out FILE [--build 25G342|any]\n  volumes <image>\n  fsls <image> [path]\n  fsmanifest <image>\n  extract <image> <path> --out FILE"
            );
        }
    }
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Err(e) = run(args) {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}
