use invoice_fixture::checkout::checkout_total_cents;

#[test]
fn invoice_half_cent_rounds_up_through_checkout() {
    assert_eq!(checkout_total_cents(1005, 1000), 1106);
}
