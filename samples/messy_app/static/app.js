// Deliberately messy sample frontend.
const express = require("express");
const cors = require("cors");

const app = express();
app.use(cors());

async function loadItems() {
  const response = await fetch("/api/items");
  return response.json();
}

async function loadUsers() {
  const response = await fetch("/api/users");
  return response.json();
}

function parse(text) {
  try {
    return JSON.parse(text);
  } catch (error) {}
}

module.exports = { app, loadItems, loadUsers, parse };
