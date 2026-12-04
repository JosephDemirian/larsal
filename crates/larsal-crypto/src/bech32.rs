//! Bech32 text (BIP-173), original checksum only, for the file format's keys
//! (E22-S3, FIL-01.9). Never Bech32m: the checksum is named in every call, so
//! the crate's accept-both decoder is not reachable from here.
//!
//! Guarantees: text over [`MAX_TEXT`] bytes is refused before any work; a read
//! gives exactly the bytes asked for, in a [`SecretBytes`] made once, or
//! [`Error::Bech32`], which holds nothing of the text; 32 KiB of stack below
//! each call is zeroed after it. Mixed case, a wrong checksum, prefix, padding
//! or length are all refused. All-lower and all-upper spellings are both read.
//!
//! One public text is longer than Bech32's 1,023-character code: age's hybrid
//! recipient (CRY-05.12), prefix [`LONG_HRP`], exactly [`LONG_TEXT`]
//! characters. It goes only through [`encode_long_lower`] and
//! [`decode_long`], with the crate's own checksum engine under the crate's
//! documented route for another checksum: Bech32's generator, residue and
//! checksum length, taken from the crate's `Bech32`, and a code length of
//! [`LONG_TEXT`]. Every other key keeps `Bech32` and its 1,023 limit.

use crate::Error;
use crate::secret::{SecretBytes, SecretString, scrubbed};
use ::bech32::primitives::decode::CheckedHrpstring;
use ::bech32::{Bech32, Checksum, Hrp};

/// The longest text read, in bytes: far above any key of the file format.
pub const MAX_TEXT: usize = 256;
/// The prefix of age's hybrid recipient (C2SP age spec, `mlkem768x25519`).
pub const LONG_HRP: &str = "age1pq";
/// A [`LONG_HRP`] text: the prefix, the separator, the 1,946 characters of a
/// 1,216-byte key and the 6 of the checksum.
pub const LONG_TEXT: usize = 1959;

/// BIP-173's checksum, unchanged, for the one longer text: past 1,023
/// characters it still checks every character, without the guarantee of
/// finding any 4 errors (the age spec's choice for this recipient).
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Bech32Long {}

impl Checksum for Bech32Long {
    type MidstateRepr = u32;
    const CODE_LENGTH: usize = LONG_TEXT;
    const CHECKSUM_LENGTH: usize = <Bech32 as Checksum>::CHECKSUM_LENGTH;
    const GENERATOR_SH: [u32; 5] = <Bech32 as Checksum>::GENERATOR_SH;
    const TARGET_RESIDUE: u32 = <Bech32 as Checksum>::TARGET_RESIDUE;
}

/// `data` as lower case Bech32 text with prefix `hrp`, for a public value.
///
/// # Errors
/// [`Error::Bech32`] for a prefix that is not valid, or text over the limit.
pub fn encode_lower(hrp: &str, data: &[u8]) -> Result<String, Error> {
    let hrp = Hrp::parse(hrp).map_err(|_| Error::Bech32)?;
    let cap = ::bech32::encoded_length::<Bech32>(hrp, data).map_err(|_| Error::Bech32)?;
    let mut text = String::with_capacity(cap);
    ::bech32::encode_lower_to_fmt::<Bech32, _>(&mut text, hrp, data).map_err(|_| Error::Bech32)?;
    Ok(text)
}

/// `data` as upper case Bech32 text with prefix `hrp`, for a secret value: the
/// text is written once, into the buffer the result wipes.
///
/// # Errors
/// [`Error::Bech32`] for a prefix that is not valid, or text over the limit.
pub fn encode_upper_secret(hrp: &str, data: &SecretBytes) -> Result<SecretString, Error> {
    scrubbed(|| {
        let hrp = Hrp::parse(hrp).map_err(|_| Error::Bech32)?;
        let cap =
            ::bech32::encoded_length::<Bech32>(hrp, data.expose()).map_err(|_| Error::Bech32)?;
        let mut text = String::with_capacity(cap);
        let done = ::bech32::encode_upper_to_fmt::<Bech32, _>(&mut text, hrp, data.expose());
        let text = SecretString::new(text);
        done.map(|()| text).map_err(|_| Error::Bech32)
    })
}

/// The `len` bytes of `text`, read as Bech32 with prefix `hrp` in either case.
///
/// # Errors
/// [`Error::Bech32`] for anything else, including Bech32m.
pub fn decode(hrp: &str, text: &str, len: usize) -> Result<SecretBytes, Error> {
    if text.len() > MAX_TEXT {
        return Err(Error::Bech32);
    }
    scrubbed(|| {
        let checked = CheckedHrpstring::new::<Bech32>(text).map_err(|_| Error::Bech32)?;
        let same = checked
            .hrp()
            .lowercase_char_iter()
            .eq(hrp.chars().map(|c| c.to_ascii_lowercase()));
        if !same || checked.validate_segwit_padding().is_err() {
            return Err(Error::Bech32);
        }
        let bytes = checked.byte_iter();
        if bytes.len() != len {
            return Err(Error::Bech32);
        }
        let mut out = SecretBytes::zeroed(len);
        out.expose_mut()
            .iter_mut()
            .zip(bytes)
            .for_each(|(o, b)| *o = b);
        Ok(out)
    })
}

/// A public key as lower case [`LONG_HRP`] text of exactly [`LONG_TEXT`]
/// characters: age's hybrid recipient (CRY-05.12).
///
/// # Errors
/// [`Error::Bech32`] for data that does not make exactly [`LONG_TEXT`]
/// characters.
pub fn encode_long_lower(data: &[u8]) -> Result<String, Error> {
    let hrp = Hrp::parse(LONG_HRP).map_err(|_| Error::Bech32)?;
    let cap = ::bech32::encoded_length::<Bech32Long>(hrp, data).map_err(|_| Error::Bech32)?;
    if cap != LONG_TEXT {
        return Err(Error::Bech32);
    }
    let mut text = String::with_capacity(cap);
    ::bech32::encode_lower_to_fmt::<Bech32Long, _>(&mut text, hrp, data)
        .map_err(|_| Error::Bech32)?;
    Ok(text)
}

/// The public bytes of a [`LONG_HRP`] text in either case: exactly
/// [`LONG_TEXT`] characters with BIP-173's checksum, never Bech32m.
///
/// # Errors
/// [`Error::Bech32`] for anything else: another length, prefix, checksum or
/// padding, or mixed case.
pub fn decode_long(text: &str) -> Result<Vec<u8>, Error> {
    if text.len() != LONG_TEXT {
        return Err(Error::Bech32);
    }
    let checked = CheckedHrpstring::new::<Bech32Long>(text).map_err(|_| Error::Bech32)?;
    let same = checked.hrp().lowercase_char_iter().eq(LONG_HRP.chars());
    if !same || checked.validate_segwit_padding().is_err() {
        return Err(Error::Bech32);
    }
    Ok(checked.byte_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{hash, pq};

    /// A demo key made once by the approved peer tool's `age-keygen -pq` in
    /// the no-network sandbox (E25-S4), and its recipient as the tool wrote it.
    const TOOL_IDENTITY: &str =
        "AGE-SECRET-KEY-PQ-1AN9RMTF6X8HZWEKJCW88E002R667LR663JCKAJGHQSLTQEF0PTCQATEAR8";
    const TOOL_RECIPIENT: &str = concat!(
        "age1pq1p4gqp8pfp3fkj6cmffefrpqsrmsjclysy6ju5rxkexx87zvtkvvnmakxqdfrc75tnxf7nuqqkemca82sw",
        "s72ca7f2qenx7wy7tnsstnukgd9rzht8y32y3xxy55c8xusvrgk55qw7dd43890ytp4lwup352ls35xmglqewyqe",
        "4ms2dvq2nwrkprpwyc4w4f2hwpv2s3cyw02rssj5u6dlmp05scxuxz5ts92c8zzcry4fsdg977qzseg4ghlggd3u",
        "j8p4dpk5fdf79tm5ltcwnwml2kjtydfuckzqz362lg7knrj7vrwagend5nhcz0h08epg38tkd452y9puk6c6lasr",
        "hyn5ztsz7wrg7j5qtfzvw5q4qfmc9czq3896tpkvkm4hnxnkdpagr5n9308ufehs6tjcv2x9c3hsst0xryujc54e",
        "x9n8e589zrcq6g5gamhyuykm5fhdf5necpzr3rjc4wy2kp6tadxqfj8glmz02209g5s0kxwvnrzlkgqwf27q3amw",
        "z5d89tzv6nnkscypnkdgttwywns3js20pvpdehgpk962yqcwjfvy3zacycq3exk2czk20w63yx2n7fd7ddf4zu8r",
        "f5gqhnnz8ylkcg34yvxqa6u3e9h2ygnyuv57valncqvrly4tq9xxvc97cud76nljpue25ge9spw5qx4mx85jpd0q",
        "vzkxgzm2l86sa9nku2mtspq0pm8dcajhm34vnel6kevwx7wwgjspy0ufqf92zhy2jh48psd2cdejhxj4z7vcq8u2",
        "yj9eez3tpzp5tlmkp4323sux2kxcv65nhpquulc56qqvy3vqqcce24te8ue0ncfd4ghy49f4wcwfysqfk5x4clgf",
        "fqqkydwsv0cgc3ssjfs8nnnpzp6vxcxpykftjqsajeq5mzz97p0qrctydqc40rekap3qtzmt49xswhf4sluavuqp",
        "ss6hjxp96vqh9w88zjpaugwrpdsnkzkp5f4cd5frgdp56g6k4chw2l58ppukhzyrny2ndza0vdz62zjz3ptqdyhp",
        "vuaaxz8clesm2def4ksqpe68pw3yn9d69fr56j32ay29wgec9cyjwqrksnstztkt76zkgm7yg37g5xw7v68vuquw",
        "kzd99vvq5wfnztecvufh5lsctmyju4mesm33vpm55t6jf0mhwk8095nfzph0748v6ju7p69wuhwh08srsxkhsm82",
        "a44p7sp94qm5c2phzv602zek4k2qhluep7ww0f5ezmgdlr6qpky0upppqh9dqtaagn7m5wxfef8560h4645v9gt2",
        "v0zlkalpc9mcqg5pl6wr93089ug5qgwq4eecerh23nuzy99jglatcaw5hm6a7fnvgt79wr3c5kgt5y2yk6q4cgen",
        "jfvxmmckxu4t9qt75tnykue4wyuy4fecc3jsqsz6e3hwszm25d09r9mp2z7uagwd6wf4ryp9tkz3ykz2ur90kphx",
        "cqfgck80p9fefw78qu85ef9lw3pzqhuy6npvza2xhr6qk3rphczurrpjc4tzz3l4vfe84cvn74jkue3pwz0twzmd",
        "v6ff2f0h06ctj059haw4zu2t3wwe4eplmf9mrd3ta2sgjggqjl2rvdq8fwyvxpyp50ud0c92pldjkucwzeqznlft",
        "s2jslvvxv5cnzkf4vctjjwk2pm0zdh98w9swf2yccyulcd65yaywgy32n8pgfe3h6z23shr9dsypqjjxmzjejgxl",
        "j2hl52qfpskqsdpfz700cf00sd8mtpcqmmt2lsld9rcaec6cctmzkkhna8xengy2zy8sagx3gwv58gf40500gr88",
        "3nmx7z4lvdu8pu3wy5qp6892l37v9zzwmxrlglq234m59j4jkwpzhn2qyu5xlra448fav4ugdj0ygtgygy6pkqkx",
        "2ma2e9jaqcjrc5myyks20dm",
    );
    /// The testkit's hybrid identity (C2SP/CCTV age testdata), and the SHA-256
    /// of the recipient text the same tool's `age-keygen -y` wrote for it.
    const TESTKIT_IDENTITY: &str =
        "AGE-SECRET-KEY-PQ-1HZLGZUPT4ETPKDEV8HSGFDCYZ4E522W0A7PU2LHT8EH9W6YLNC3SW78XKG";
    const TESTKIT_RECIPIENT_SHA256: &str =
        "3391361ba4a3d211173b3161b1460630cee790d95b732cd447313243226cb082";

    fn hexed(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    fn recipient_of(identity: &str) -> String {
        let seed = decode("AGE-SECRET-KEY-PQ-", identity, pq::SEED).unwrap();
        encode_long_lower(&pq::xwing_public(&seed).unwrap()).unwrap()
    }

    /// The checksum Bech32m uses, at the same length: what the long route must
    /// never take.
    #[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
    enum Bech32mLong {}

    impl Checksum for Bech32mLong {
        type MidstateRepr = u32;
        const CODE_LENGTH: usize = LONG_TEXT;
        const CHECKSUM_LENGTH: usize = 6;
        const GENERATOR_SH: [u32; 5] = <::bech32::Bech32m as Checksum>::GENERATOR_SH;
        const TARGET_RESIDUE: u32 = <::bech32::Bech32m as Checksum>::TARGET_RESIDUE;
    }

    #[test]
    fn cry05_12_the_long_checksum_is_bech32_with_a_longer_code_only() {
        Bech32Long::sanity_check();
        assert_eq!(Bech32Long::GENERATOR_SH, Bech32::GENERATOR_SH);
        assert_eq!(Bech32Long::TARGET_RESIDUE, 1);
        assert_eq!(Bech32Long::CHECKSUM_LENGTH, Bech32::CHECKSUM_LENGTH);
        assert_eq!(Bech32Long::CODE_LENGTH, LONG_TEXT);
        // Every other key keeps the 1,023 code length.
        assert_eq!(Bech32::CODE_LENGTH, 1023);
        // "demo1", 1,024 data characters and the checksum: 1,035 characters.
        assert_eq!(encode_lower("demo", &[7; 640]).err(), Some(Error::Bech32));
        assert!(encode_lower("demo", &[7; 620]).is_ok());
    }

    #[test]
    fn cry05_12_long_text_reads_and_writes_the_tools_recipients() {
        assert_eq!(TOOL_RECIPIENT.len(), LONG_TEXT);
        let key = decode_long(TOOL_RECIPIENT).unwrap();
        assert_eq!(key.len(), pq::PUBLIC_KEY);
        assert_eq!(encode_long_lower(&key).unwrap(), TOOL_RECIPIENT);
        // The tool's recipient is the public key of the tool's identity, so the
        // X-Wing key Larsal expands from a seed is the tool's too.
        assert_eq!(recipient_of(TOOL_IDENTITY), TOOL_RECIPIENT);
        let testkit = recipient_of(TESTKIT_IDENTITY);
        assert_eq!(
            hexed(hash::sha256(&[testkit.as_bytes()]).expose()),
            TESTKIT_RECIPIENT_SHA256
        );
        // All upper case reads as the same key.
        let upper = TOOL_RECIPIENT.to_ascii_uppercase();
        assert_eq!(decode_long(&upper).unwrap(), key);
    }

    #[test]
    fn cry05_12_long_text_refuses_bech32m_mixed_case_and_wrong_shapes() {
        let key = decode_long(TOOL_RECIPIENT).unwrap();
        // The same key under Bech32m's checksum.
        let hrp = Hrp::parse(LONG_HRP).unwrap();
        let mut m = String::new();
        ::bech32::encode_lower_to_fmt::<Bech32mLong, _>(&mut m, hrp, &key).unwrap();
        assert_eq!(m.len(), LONG_TEXT);
        assert_ne!(m, TOOL_RECIPIENT);
        assert_eq!(decode_long(&m).err(), Some(Error::Bech32));
        // Mixed case.
        let mut mixed = TOOL_RECIPIENT.to_string();
        mixed.replace_range(..1, "A");
        assert_eq!(decode_long(&mixed).err(), Some(Error::Bech32));
        // One character changed, anywhere.
        for at in [8, 900, LONG_TEXT - 1] {
            let mut bent = TOOL_RECIPIENT.as_bytes().to_vec();
            bent[at] = if bent[at] == b'q' { b'p' } else { b'q' };
            let bent = String::from_utf8(bent).unwrap();
            assert_eq!(decode_long(&bent).err(), Some(Error::Bech32), "{at}");
        }
        // Cut by one, one more, or another prefix.
        assert_eq!(
            decode_long(&TOOL_RECIPIENT[..LONG_TEXT - 1]).err(),
            Some(Error::Bech32)
        );
        assert_eq!(
            decode_long(&format!("{TOOL_RECIPIENT}q")).err(),
            Some(Error::Bech32)
        );
        let other = TOOL_RECIPIENT.replacen("age1pq1", "age1pz1", 1);
        assert_eq!(decode_long(&other).err(), Some(Error::Bech32));
        // Other data lengths do not make a long text, and the short route
        // refuses the long text.
        assert_eq!(encode_long_lower(&key[1..]).err(), Some(Error::Bech32));
        assert_eq!(
            encode_long_lower(&[key.clone(), vec![0]].concat()).err(),
            Some(Error::Bech32)
        );
        assert_eq!(
            decode(LONG_HRP, TOOL_RECIPIENT, pq::PUBLIC_KEY).err(),
            Some(Error::Bech32)
        );
    }

    #[test]
    fn cry05_12_fil01_23_a_long_text_with_its_own_checksum_under_another_prefix_is_refused() {
        // The tool's key, written with the long checksum under prefixes of the
        // same length: only the prefix is wrong, so only the prefix check can
        // refuse it.
        let key = decode_long(TOOL_RECIPIENT).unwrap();
        for prefix in ["age1pz", "age1qp", "agf1pq", "ag01pq"] {
            let hrp = Hrp::parse(prefix).unwrap();
            let mut text = String::new();
            ::bech32::encode_lower_to_fmt::<Bech32Long, _>(&mut text, hrp, &key).unwrap();
            assert_eq!(text.len(), LONG_TEXT, "{prefix}");
            let checked = CheckedHrpstring::new::<Bech32Long>(&text).unwrap();
            assert!(checked.validate_segwit_padding().is_ok(), "{prefix}");
            assert_eq!(decode_long(&text).err(), Some(Error::Bech32), "{prefix}");
            assert_eq!(
                decode_long(&text.to_ascii_uppercase()).err(),
                Some(Error::Bech32),
                "{prefix}"
            );
        }
        // Control: the same writing under the card's prefix reads.
        let hrp = Hrp::parse(LONG_HRP).unwrap();
        let mut text = String::new();
        ::bech32::encode_lower_to_fmt::<Bech32Long, _>(&mut text, hrp, &key).unwrap();
        assert_eq!(text, TOOL_RECIPIENT);
        assert_eq!(decode_long(&text).unwrap(), key);
    }

    /// Checker 2's inputs (E25-S4): the tool's recipient and identity with the
    /// lowest padding bit set and the checksum written again. The tool refuses
    /// both. The recipient by its SHA-256, the identity as text.
    const PADDED_RECIPIENT_SHA256: &str =
        "fab493ef04980cd83d245b27dc36a0b6eaeed2960055a10f260a27c9c041ffad";
    const PADDED_IDENTITY: &str =
        "AGE-SECRET-KEY-PQ-1AN9RMTF6X8HZWEKJCW88E002R667LR663JCKAJGHQSLTQEF0PTCPQADG74";

    /// `data` under `hrp` with checksum `Ck`, through the crate's encoder, with
    /// `pad` set in its last data character: in the padding bits, when the
    /// data's bits do not fill whole characters.
    fn written<Ck: Checksum>(hrp: &str, data: &[u8], pad: u8) -> String {
        use ::bech32::{ByteIterExt, Fe32, Fe32IterExt};
        let hrp = Hrp::parse(hrp).unwrap();
        let mut chars: Vec<Fe32> = data.iter().copied().bytes_to_fes().collect();
        let last = chars.last_mut().unwrap();
        *last = Fe32::try_from(last.to_u8() | pad).unwrap();
        chars
            .into_iter()
            .with_checksum::<Ck>(&hrp)
            .chars()
            .collect()
    }

    #[test]
    fn cry05_12_fil01_23_padding_bits_that_are_not_zero_are_refused_under_a_valid_checksum() {
        // The recipient: 1,216 bytes in 1,946 characters, so 2 padding bits.
        let key = decode_long(TOOL_RECIPIENT).unwrap();
        assert_eq!(written::<Bech32Long>(LONG_HRP, &key, 0), TOOL_RECIPIENT);
        let text = written::<Bech32Long>(LONG_HRP, &key, 1);
        assert_eq!(text.len(), LONG_TEXT);
        assert_eq!(
            hexed(hash::sha256(&[text.as_bytes()]).expose()),
            PADDED_RECIPIENT_SHA256
        );
        // Its checksum holds and it carries the same bytes: only the padding
        // is wrong, so only the padding check can refuse it.
        let checked = CheckedHrpstring::new::<Bech32Long>(&text).unwrap();
        assert!(checked.validate_segwit_padding().is_err());
        assert_eq!(checked.byte_iter().collect::<Vec<u8>>(), key);
        assert_eq!(decode_long(&text).err(), Some(Error::Bech32));
        assert_eq!(
            decode_long(&text.to_ascii_uppercase()).err(),
            Some(Error::Bech32)
        );

        // The identity: 32 bytes in 52 characters, so 4 padding bits.
        let hrp = "AGE-SECRET-KEY-PQ-";
        let seed = decode(hrp, TOOL_IDENTITY, pq::SEED).unwrap();
        let upper = |text: String| text.to_ascii_uppercase();
        assert_eq!(
            upper(written::<Bech32>(hrp, seed.expose(), 0)),
            TOOL_IDENTITY
        );
        let text = upper(written::<Bech32>(hrp, seed.expose(), 1));
        assert_eq!(text, PADDED_IDENTITY);
        let checked = CheckedHrpstring::new::<Bech32>(&text).unwrap();
        assert!(checked.validate_segwit_padding().is_err());
        assert_eq!(checked.byte_iter().collect::<Vec<u8>>(), seed.expose());
        assert_eq!(decode(hrp, &text, pq::SEED).err(), Some(Error::Bech32));
        assert_eq!(
            decode(hrp, &text.to_ascii_lowercase(), pq::SEED).err(),
            Some(Error::Bech32)
        );
    }
}
