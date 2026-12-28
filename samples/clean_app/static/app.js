// The page's small script: it fills in the greeting the server rendered.
const output = document.querySelector("#greeting");

function showGreeting(text) {
  if (!output) {
    return;
  }
  output.textContent = text;
}

showGreeting(output ? output.dataset.text || "Hello, friend." : "");
