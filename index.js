require('dotenv').config();

const express = require('express');
const bodyParser = require('body-parser');
const session = require('express-session');
const path = require('path');
const bcrypt = require('bcrypt');

const db = require('./db'); 

const app = express();
const PORT = 3000;

// MIDDLEWARE 
app.use(bodyParser.urlencoded({ extended: true }));
app.use(bodyParser.json());
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

app.use(session({
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false
}));

// function for require Login 
function requireLogin(req, res, next) {
  if (req.session.loggedin) return next();
  return res.redirect('/login.html');
}

// function for Input validation for SQL INJECTION prevention
function hasSQLChars(value) {
  const sqlPattern =  /(--|['";])/;
  return sqlPattern.test(value);
}

// AUTH ROUTES 

// LOGIN
app.post('/login', (req, res) => {
  const { email, password } = req.body;

  const sql = 'SELECT * FROM USERS WHERE Username = ? LIMIT 1';
  db.query(sql, [email], async (err, results) => {
    if (err) {
      console.error(err);
      return res.status(500).send("Server error");
    }

    if (!results || results.length === 0) {
      return res.send('<script>alert("Wrong credentials"); window.location.href="/login.html";</script>');
    }

    const user = results[0];
    const match = await bcrypt.compare(password, user.Password);
    if (!match) {
      return res.send('<script>alert("Wrong credentials"); window.location.href="/login.html";</script>');
    }

    req.session.loggedin = true;
    req.session.userId = user.UserID;
    req.session.username = user.Username;

    res.redirect('/dashboard');
  });
});

// LOGOUT
app.get('/logout', (req, res) => {
  req.session.destroy(() => {
    res.clearCookie('connect.sid');
    res.redirect('/login.html');
  });
});

// PROTECTED PAGES
app.get('/dashboard', requireLogin, (req, res) => {
  res.render('dashboard', {
  });
});


// API 

app.get('/api/my-requests', requireLogin, (req, res) => {
  db.query(
    'SELECT * FROM AUDIT_REQUESTS WHERE UserID = ? ORDER BY RequestID DESC',
    [req.session.userId],
    (err, results) => {
      if (err) return res.status(500).json({ message: "DB error" });
      res.json(results);
    }
  );
});

app.get('/api/request/:id/report.txt', requireLogin, (req, res) => {
  const requestId = req.params.id;

  db.query(
    'SELECT RequestID, Status FROM AUDIT_REQUESTS WHERE RequestID = ? AND UserID = ?',
    [requestId, req.session.userId],
    (err, rows) => {
      if (err) return res.status(500).send('DB error');
      if (rows.length === 0) return res.status(404).send('Not found');

      if (rows[0].Status !== 'Completed') return res.status(403).send('Report not ready');

      db.query(
        'SELECT * FROM AUDIT_FINDINGS WHERE RequestID = ? ORDER BY FindingID ASC',
        [requestId],
        (err2, findings) => {
          if (err2) return res.status(500).send('DB error');

          const lines = [];
          lines.push(`SAAMS Audit Report`);
          lines.push(`RequestID: ${requestId}`);
          lines.push(`Generated: ${new Date().toLocaleString()}`);
          lines.push('----------------------------------------');

          findings.forEach((f, i) => {
            lines.push(`${i + 1}) ${f.VulnerabilityName ?? '-'}`);
            lines.push(`   RiskScore: ${f.RiskScore ?? '-'}`);
            lines.push(`   RiskLevel: ${f.RiskLevel ?? '-'}`);
            if (f.Evidence) lines.push(`   Evidence: ${f.Evidence}`);
            if (f.Recommendation) lines.push(`   Recommendation: ${f.Recommendation}`);
            lines.push('');
          });

          const content = lines.join('\n');

          res.setHeader('Content-Type', 'text/plain; charset=utf-8');
          res.setHeader('Content-Disposition', `attachment; filename="audit-report-${requestId}.txt"`);
          res.send(content);
        }
      );
    }
  );
});


// FORMS 
app.post('/submit-request', requireLogin, (req, res) => {
  const { description } = req.body;

  if (hasSQLChars(description)) {
    return res.send(`
      <script>
        alert("Invalid characters detected in input.");
        window.location.href="/dashboard";
      </script>
    `);
  }

  const sql = 'INSERT INTO AUDIT_REQUESTS (UserID, Description, Status) VALUES (?, ?, "Pending")';

  db.query(sql, [req.session.userId, description], err => {
    if (err) return res.status(500).send("DB error");
    res.redirect('/dashboard');
  });
});


app.post('/contact', (req, res) => {
  const { name, email, phone, message } = req.body;

  if ([name, email, phone, message].some(hasSQLChars)) {
    return res.send(`
      <script>
        alert("Invalid characters detected in input.");
        window.location.href="/contact.html";
      </script>
    `);
  }

  const sql = 'INSERT INTO CONTACT_MESSAGES (Name, Email, Phone, Message) VALUES (?, ?, ?, ?)';

  db.query(sql, [name, email, phone, message], err => {
    if (err) return res.status(500).send("DB error");
    res.send('<script>alert("Message sent"); window.location.href="/contact.html";</script>');
  });
});


// SEARCH 
app.get('/search', (req, res) => {
    const searchTerm = req.query.q;

    if (!searchTerm) {
        return res.send(`
            <script>
                alert("Please enter a keyword!");
                window.location.href="/index.html";
            </script>
        `);
    }

    const sql = `
        SELECT *
        FROM SERVICES
        WHERE Title LIKE ? OR Description LIKE ?
    `;

    const keyword = `%${searchTerm}%`;

    db.query(sql, [keyword, keyword], (err, results) => {
        if (err) throw err;

        let cards = '';

        if (results.length > 0) {
            results.forEach(s => {
                cards += `
                    <div class="col-md-4 mb-4">
                        <div class="card h-100 shadow-sm text-center p-3 border-primary">
                            <div class="card-body">
                                <div style="font-size: 3rem;">${s.Icon}</div>
                                <h3 class="h4 text-primary">${s.Title}</h3>
                                <p class="text-muted">${s.Description}</p>
                                <a href="/contact.html" class="btn btn-outline-primary btn-sm">
                                    Request Service
                                </a>
                            </div>
                        </div>
                    </div>
                `;
            });
        } else {
            cards = `
                <div class="col-12 text-center">
                    <div class="alert alert-warning">
                        No services found for "<strong>${searchTerm}</strong>"
                    </div>
                </div>
            `;
        }

        res.send(`
            <!doctype html>
            <html lang="en">
            <head>
                <meta charset="utf-8">
                <meta name="viewport" content="width=device-width, initial-scale=1">
                <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css" rel="stylesheet">
                <title>Search Results</title>
            </head>
            <body class="bg-light">
                <div class="container mt-5">
                    <h2 class="mb-4 text-center">
                        Search Results for "${searchTerm}"
                    </h2>
                    <div class="row justify-content-center">
                        ${cards}
                    </div>
                    <div class="text-center mt-4">
                        <a href="/index.html" class="btn btn-secondary">Back</a>
                    </div>
                </div>
            </body>
            </html>
        `);
    });
});

// STATIC FILES 
app.use(express.static(path.join(__dirname, 'public_html')));


app.listen(PORT, () => {
  console.log(`Server running at http://localhost:${PORT}`);
});
