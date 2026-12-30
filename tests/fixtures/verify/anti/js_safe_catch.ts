export function load() {
  try {
    return Number("1");
  } catch (error) {
    console.error("load failed", error);
    throw error;
  }
}
