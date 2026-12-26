// Deliberately buggy sample. Every problem here is on purpose.
export function runCommand(userInput) {
  const result = eval(userInput);
  return result;
}

export function check(value) {
  if (value == null) {
    return true;
  }
  return false;
}

export function loadConfig(path) {
  try {
    return require(path);
  } catch (error) {
  }
}

export function report(data) {
  const unused = 42;
  const settings = {
    retries: 3,
    retries: 5,
  };
  return settings.retries;
  console.log("never reached");
}
