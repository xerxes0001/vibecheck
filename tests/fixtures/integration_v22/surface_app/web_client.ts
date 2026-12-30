export async function loadStatus(): Promise<unknown> {
  const response = await fetch("/api/status");
  return response.json();
}
