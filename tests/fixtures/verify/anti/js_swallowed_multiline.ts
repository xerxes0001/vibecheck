export function load() {
  try {
    return Number("1");
  } catch (error) {
    throw error;
  }
}

export function save() {
  try {
    return Number("2");
  } catch (error) {
  }
}
