//! The X448 vectors of Wycheproof.

extern crate alloc;
extern crate std;

use alloc::vec::Vec;
use std::fs::File;

use serde::Deserialize;

use super::{backends, x448_on};

#[derive(Deserialize)]
struct TestFile {
    #[serde(rename(deserialize = "numberOfTests"))]
    number_of_tests: usize,
    #[serde(rename(deserialize = "testGroups"))]
    groups: Vec<TestGroup>,
}

#[derive(Deserialize)]
struct TestGroup {
    tests: Vec<Test>,
}

#[derive(Deserialize)]
struct Test {
    #[serde(rename(deserialize = "tcId"))]
    id: usize,
    flags: Vec<Flag>,
    #[serde(with = "hex::serde")]
    public: Vec<u8>,
    #[serde(with = "hex::serde")]
    private: Vec<u8>,
    #[serde(with = "hex::serde")]
    shared: Vec<u8>,
    result: ExpectedResult,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
enum ExpectedResult {
    Valid,
    Invalid,
    Acceptable,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq)]
enum Flag {
    ZeroSharedSecret,
    #[serde(other)]
    Other,
}

fn load_tests() -> Vec<Test> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/thirdparty/wycheproof/testvectors_v1/x448_test.json"
    );
    let data_file = File::open(path)
        .expect("failed to open data file (try running `git submodule update --init`)");
    let file: TestFile = serde_json::from_reader(data_file).expect("invalid test JSON");

    let tests: Vec<Test> = file.groups.into_iter().flat_map(|g| g.tests).collect();
    assert_eq!(tests.len(), file.number_of_tests);
    tests
}

#[test]
fn x448_agrees_with_wycheproof() {
    for test in load_tests() {
        let private = <[u8; 56]>::try_from(test.private.as_slice()).unwrap();
        let Ok(public) = <[u8; 56]>::try_from(test.public.as_slice()) else {
            assert_eq!(test.result, ExpectedResult::Invalid, "tcId {}", test.id);
            continue;
        };
        assert_ne!(test.result, ExpectedResult::Invalid, "tcId {}", test.id);

        for backend in backends() {
            let shared = x448_on(backend, &public, &private);
            assert_eq!(
                shared.is_none(),
                test.flags.contains(&Flag::ZeroSharedSecret),
                "tcId {} {backend:?}",
                test.id
            );
            assert_eq!(
                shared.unwrap_or([0; 56]).as_slice(),
                test.shared,
                "tcId {} {backend:?}",
                test.id
            );
        }
    }
}
