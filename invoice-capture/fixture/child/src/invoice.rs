/// Calculates tax on cents at a non-negative rate measured in basis points.
pub(crate) fn tax_cents(subtotal_cents: u32, tax_basis_points: u32) -> u64 {
    let scaled_tax = u64::from(subtotal_cents) * u64::from(tax_basis_points);
    let whole_cents = scaled_tax / 10_000;
    let round_up = scaled_tax % 10_000 >= 5_000;
    whole_cents + (round_up as u64)
}
