use anathema_media::stage::stage_archive;
use md5::{Digest, Md5};
use std::fs;

#[test]
fn staged_pieces_join_back_to_the_archive() {
    let src = fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/small.aa")).unwrap();
    let out = std::env::temp_dir().join(format!("anathema-stage-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&out);
    fs::create_dir_all(&out).unwrap();
    let piece = (src.len() as u64 / 3).max(1);
    let r = stage_archive(&src[..], &out, piece, &mut || {}).unwrap();

    assert!(r.pieces.len() >= 3, "{} pieces", r.pieces.len());
    assert_eq!(r.archive_bytes, src.len() as u64);
    let mut joined = Vec::new();
    for (name, n, hex) in &r.pieces {
        let b = fs::read(out.join(name)).unwrap();
        assert!(b.len() as u64 <= piece);
        assert_eq!(b.len() as u64, *n);
        let got: String = Md5::digest(&b).iter().map(|x| format!("{x:02x}")).collect();
        assert_eq!(&got, hex);
        joined.extend_from_slice(&b);
    }
    assert_eq!(joined, src);

    let md5 = fs::read_to_string(out.join("md5.txt")).unwrap();
    assert_eq!(md5.lines().count(), r.pieces.len());
    assert!(md5.lines().next().unwrap().ends_with(" payload.aa.000"));
    let index = fs::read_to_string(out.join("index.tsv")).unwrap();
    assert_eq!(index.lines().count() as u64, r.entries);
    assert!(r.entries > 0);
    fs::remove_dir_all(&out).unwrap();
}
