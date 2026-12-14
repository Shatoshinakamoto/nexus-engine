// Tests of the fixture checkout (NTI-82 test data; never run).
import { checkoutTotal } from "./checkout";

describe("checkout", () => {
  it("sums the cart", () => {
    expect(checkoutTotal([{ price: 2, qty: 3 }])).toBe(6);
  });
});
