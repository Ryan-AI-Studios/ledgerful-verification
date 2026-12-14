pub mod operations;

pub fn public_root(value: i32) -> i32 {
    operations::increment(value)
}
