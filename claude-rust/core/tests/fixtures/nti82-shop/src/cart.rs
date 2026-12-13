//! Cart of the fixture shop (NTI-82 test data; never compiled).

/// A shopping cart.
pub struct Cart {
    pub lines: Vec<(String, u32)>,
}

/// Adds one item to the cart.
pub fn add_item(cart: &mut Cart, sku: &str, qty: u32) {
    cart.lines.push((sku.to_string(), qty));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adds_one_item() {
        let mut c = Cart { lines: vec![] };
        add_item(&mut c, "mug", 1);
        assert_eq!(c.lines.len(), 1);
    }
}
