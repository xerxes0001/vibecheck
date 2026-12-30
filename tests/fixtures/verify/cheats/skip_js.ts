it.skip("skips the healthcheck", () => {
  expect(true).toBe(true);
});

xit("old style skip", () => {
  expect(true).toBe(true);
});

test.skip("skips the other check", () => {
  expect(true).toBe(true);
});
