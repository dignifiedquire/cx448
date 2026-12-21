//! Both Elligator maps, and both inverses with every hint, on any point.
#![no_main]

use cx448_fuzz::{input::Input, pair::PointPair};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut input = Input::new(data);
    let first = input.field_bytes();
    let second = input.field_bytes();
    let mut hashed_data = [0; 112];
    hashed_data[..56].copy_from_slice(&first);
    hashed_data[56..].copy_from_slice(&second);

    let points = [
        PointPair::point_from_hash_nonuniform(&first),
        PointPair::point_from_hash_uniform(&hashed_data),
        PointPair::arbitrary(&mut input),
    ];
    for point in points {
        point.check_encodings();
        point.check_elligator_inverses(&second);
    }
});
