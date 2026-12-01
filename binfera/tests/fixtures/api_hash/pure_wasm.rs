#[path = "../../../src/api_hash/pack.rs"]
pub mod pack;
#[path = "../../../src/api_hash/vectors.rs"]
mod vectors;

#[no_mangle]
pub extern "C" fn verify_api_hash_vectors() -> u32 {
    vectors::verify().map_or(0, |count| count as u32)
}
