//! The Ed448 vectors of Wycheproof.

extern crate alloc;
extern crate std;

use alloc::vec::Vec;
use std::fs::File;

use serde::Deserialize;

use super::{
    super::{Mode, Signature, decaf_ed448_verify},
    verify_with_full_size_scalars,
};
use crate::point::EddsaPoint;

#[derive(Deserialize)]
struct TestFile {
    #[serde(rename(deserialize = "numberOfTests"))]
    number_of_tests: usize,
    #[serde(rename(deserialize = "testGroups"))]
    groups: Vec<TestGroup>,
}

#[derive(Deserialize)]
struct TestGroup {
    #[serde(rename(deserialize = "publicKey"))]
    public_key: PublicKey,
    tests: Vec<Test>,
}

#[derive(Deserialize)]
struct PublicKey {
    #[serde(with = "hex::serde")]
    pk: Vec<u8>,
}

#[derive(Deserialize)]
struct Test {
    #[serde(rename(deserialize = "tcId"))]
    id: usize,
    #[serde(with = "hex::serde")]
    msg: Vec<u8>,
    #[serde(with = "hex::serde")]
    sig: Vec<u8>,
    result: ExpectedResult,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
enum ExpectedResult {
    Valid,
    Invalid,
}

fn load_tests() -> TestFile {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/thirdparty/wycheproof/testvectors_v1/ed448_test.json"
    );
    let data_file = File::open(path)
        .expect("failed to open data file (try running `git submodule update --init`)");
    serde_json::from_reader(data_file).expect("invalid test JSON")
}

#[test]
fn verify_agrees_with_wycheproof() {
    let file = load_tests();
    let mut count = 0;
    for group in &file.groups {
        let public_key = <[u8; 57]>::try_from(group.public_key.pk.as_slice()).unwrap();
        for test in &group.tests {
            count += 1;
            let is_valid = <[u8; 114]>::try_from(test.sig.as_slice()).is_ok_and(|signature| {
                let result = decaf_ed448_verify(
                    &Signature::from_bytes(&signature),
                    &EddsaPoint(public_key),
                    &test.msg,
                    Mode::Ed448,
                    b"",
                );
                let full_size = verify_with_full_size_scalars(
                    &signature,
                    &public_key,
                    &test.msg,
                    Mode::Ed448,
                    b"",
                );
                assert_eq!(result, full_size, "tcId {}", test.id);
                result.is_ok()
            });
            let expected = test.result == ExpectedResult::Valid;
            assert_eq!(is_valid, expected, "tcId {}", test.id);
        }
    }
    assert_eq!(count, file.number_of_tests);
}
