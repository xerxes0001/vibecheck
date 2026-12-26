// Bundled ESLint configuration for VibeCheck.
//
// Only core rules are used, so a scan needs no plugins and no network. The
// rules chosen are the ones that catch mistakes AI-written JavaScript tends to
// make, not style preferences.
const nodeAndBrowserGlobals = {
  require: "readonly",
  module: "writable",
  exports: "writable",
  process: "readonly",
  console: "readonly",
  __dirname: "readonly",
  __filename: "readonly",
  Buffer: "readonly",
  setTimeout: "readonly",
  clearTimeout: "readonly",
  setInterval: "readonly",
  clearInterval: "readonly",
  fetch: "readonly",
  window: "readonly",
  document: "readonly",
  navigator: "readonly",
  localStorage: "readonly",
  alert: "readonly",
};

export default [
  {
    files: ["**/*.js", "**/*.mjs", "**/*.cjs", "**/*.jsx", "**/*.ts", "**/*.tsx"],
    languageOptions: {
      ecmaVersion: "latest",
      sourceType: "module",
      globals: nodeAndBrowserGlobals,
    },
    rules: {
      "no-eval": "error",
      "no-implied-eval": "error",
      "no-new-func": "error",
      "no-unused-vars": "error",
      "no-undef": "error",
      "no-dupe-keys": "error",
      "no-dupe-args": "error",
      "no-unreachable": "error",
      "no-func-assign": "error",
      "no-cond-assign": "error",
      "no-constant-condition": "warn",
      "no-empty": "warn",
      "no-async-promise-executor": "error",
      "no-prototype-builtins": "warn",
      "no-return-await": "warn",
      "no-self-compare": "warn",
      "no-template-curly-in-string": "warn",
      "eqeqeq": "warn",
      "use-isnan": "error",
      "valid-typeof": "error",
      "require-atomic-updates": "warn",
      "no-unmodified-loop-condition": "warn",
    },
  },
];
