const apiUrl = "http://localhost:8000/api";

export function load() {
  return fetch(apiUrl).then((response) => response.json());
}
