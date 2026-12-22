#![no_main]

libfuzzer_sys::fuzz_target!(|input: &[u8]| capgate_fuzz::destination(input));
