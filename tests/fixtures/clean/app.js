const crypto = require("crypto");

function render(el, userText) {
  el.textContent = userText;
}

function makeToken() {
  return crypto.randomBytes(16).toString("hex");
}

function search(db, term) {
  db.query("SELECT * FROM items WHERE name = ?", [term]);
}
