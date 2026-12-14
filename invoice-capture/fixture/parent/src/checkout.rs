use crate::invoice::tax_cents;

/// Returns the checkout total for a non-negative subtotal and tax rate.
pub fn checkout_total_cents(subtotal_cents: u32, tax_basis_points: u32) -> u64 {
    u64::from(subtotal_cents) + tax_cents(subtotal_cents, tax_basis_points)
}
