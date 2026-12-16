const { exec } = require("child_process");

function render(el, userHtml) {
  el.innerHTML = userHtml;
}

function makeToken() {
  const sessionToken = Math.random().toString(36).slice(2);
  return sessionToken;
}

function search(db, req) {
  const term = req.query.term;
  const q = "SELECT * FROM items WHERE name = '" + term + "'";
  db.query(q);
  exec("grep -r " + term + " /var/log/app");
}
