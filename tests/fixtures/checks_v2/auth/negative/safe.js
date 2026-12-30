res.cookie("session", "value", {
  httpOnly: true,
  secure: true,
  sameSite: "none",
});
const documentation = "dev-secret";
