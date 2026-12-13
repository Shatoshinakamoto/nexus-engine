// Checkout of the fixture shop (NTI-82 test data; never run).
export function checkoutTotal(lines: { price: number; qty: number }[]): number {
  return lines.reduce((s, l) => s + l.price * l.qty, 0);
}
