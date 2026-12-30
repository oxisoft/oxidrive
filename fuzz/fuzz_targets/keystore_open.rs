#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| oxisoft_drive_fuzz::keystore_open(data));
