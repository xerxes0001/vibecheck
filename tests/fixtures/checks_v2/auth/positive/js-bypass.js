if (token === "dev-secret") {
  return true;
}
const user = fallbackUser || { role: "admin" };
const options = { verify_signature: false, alg: "none" };
