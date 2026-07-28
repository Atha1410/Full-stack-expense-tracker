const express = require('express');
const path = require('path');
const { DatabaseSync } = require('node:sqlite');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const cookieParser = require('cookie-parser');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'expense-tracker-secret';
const DB_PATH = path.join(__dirname, 'expense_tracker.db');

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));
app.use(express.urlencoded({ extended: true }));
app.use(express.static(path.join(__dirname, 'public')));
app.use(cookieParser());

const db = new DatabaseSync(DB_PATH);

function initializeDb() {
  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE NOT NULL,
      password TEXT NOT NULL,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS expenses (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER NOT NULL,
      category TEXT NOT NULL,
      amount REAL NOT NULL,
      comments TEXT,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY (user_id) REFERENCES users(id)
    );
  `);
}

function authenticate(req, res, next) {
  const token = req.cookies.token;
  if (!token) {
    return res.redirect('/login');
  }

  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch (error) {
    res.redirect('/login');
  }
}

function getExpensesByUser(userId) {
  return db.prepare('SELECT * FROM expenses WHERE user_id = ? ORDER BY created_at DESC').all(userId);
}

function getExpenseById(expenseId, userId) {
  return db.prepare('SELECT * FROM expenses WHERE id = ? AND user_id = ?').get(expenseId, userId);
}

function buildSummary(expenses) {
  const totalAmount = expenses.reduce((sum, expense) => sum + Number(expense.amount), 0);
  const expenseCount = expenses.length;
  const largestExpense = expenses.reduce((max, expense) => {
    const currentAmount = Number(expense.amount);
    const highestAmount = max ? Number(max.amount) : 0;
    return currentAmount > highestAmount ? expense : max;
  }, null);

  return {
    totalAmount,
    expenseCount,
    largestExpense: largestExpense ? { ...largestExpense, amount: Number(largestExpense.amount) } : null,
    recentActivity: expenses.slice(0, 4)
  };
}

function filterExpenses(expenses, query) {
  const search = query.search ? query.search.trim().toLowerCase() : '';
  const minAmount = query.minAmount !== undefined && query.minAmount !== '' ? Number(query.minAmount) : null;
  const maxAmount = query.maxAmount !== undefined && query.maxAmount !== '' ? Number(query.maxAmount) : null;

  return expenses.filter((expense) => {
    if (search) {
      const content = `${expense.category} ${expense.comments || ''}`.toLowerCase();
      if (!content.includes(search)) {
        return false;
      }
    }

    const amount = Number(expense.amount);
    if (minAmount !== null && amount < minAmount) {
      return false;
    }
    if (maxAmount !== null && amount > maxAmount) {
      return false;
    }

    return true;
  });
}

function getUserByUsername(username) {
  return db.prepare('SELECT * FROM users WHERE username = ?').get(username);
}

function createUser(username, password) {
  return db.prepare('INSERT INTO users (username, password) VALUES (?, ?)').run(username, password);
}

function createExpense(userId, category, amount, comments) {
  return db.prepare('INSERT INTO expenses (user_id, category, amount, comments) VALUES (?, ?, ?, ?)').run(userId, category, amount, comments);
}

function updateExpense(expenseId, userId, category, amount, comments) {
  return db.prepare('UPDATE expenses SET category = ?, amount = ?, comments = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ? AND user_id = ?').run(category, amount, comments, expenseId, userId);
}

function deleteExpense(expenseId, userId) {
  return db.prepare('DELETE FROM expenses WHERE id = ? AND user_id = ?').run(expenseId, userId);
}

app.get('/signup', (req, res) => {
  res.render('signup', { error: null });
});

app.post('/signup', async (req, res) => {
  const { username, password } = req.body;

  if (!username || !password) {
    return res.render('signup', { error: 'Please provide both username and password.' });
  }

  try {
    const hashedPassword = await bcrypt.hash(password, 10);
    createUser(username, hashedPassword);
    res.redirect('/login');
  } catch (error) {
    if (error.code === 'SQLITE_CONSTRAINT_UNIQUE') {
      return res.render('signup', { error: 'That username is already taken.' });
    }
    res.status(500).send('Unable to create account.');
  }
});

app.get('/login', (req, res) => {
  res.render('login', { error: null });
});

app.post('/login', async (req, res) => {
  const { username, password } = req.body;
  const user = getUserByUsername(username);

  if (!user) {
    return res.render('login', { error: 'Invalid username or password.' });
  }

  const isValid = await bcrypt.compare(password, user.password);
  if (!isValid) {
    return res.render('login', { error: 'Invalid username or password.' });
  }

  const token = jwt.sign({ userId: user.id, username: user.username }, JWT_SECRET, { expiresIn: '1h' });
  res.cookie('token', token, { httpOnly: true, sameSite: 'lax' });
  res.redirect('/expenses');
});

app.get('/logout', (req, res) => {
  res.clearCookie('token');
  res.redirect('/login');
});

app.get('/', authenticate, (req, res) => {
  res.redirect('/expenses');
});

app.get('/expenses', authenticate, (req, res) => {
  const allExpenses = getExpensesByUser(req.user.userId);
  const expenses = filterExpenses(allExpenses, req.query);
  res.render('expenses', {
    expenses,
    editingExpense: null,
    error: req.query.error || null,
    success: req.query.success || null,
    user: req.user,
    summary: buildSummary(expenses),
    filters: {
      search: req.query.search || '',
      minAmount: req.query.minAmount || '',
      maxAmount: req.query.maxAmount || ''
    }
  });
});

app.post('/expenses', authenticate, (req, res) => {
  const { category, amount, comments } = req.body;

  if (!category || !amount) {
    return res.redirect('/expenses?error=Please fill category and amount.');
  }

  const parsedAmount = Number(amount);
  if (Number.isNaN(parsedAmount) || parsedAmount <= 0) {
    return res.redirect('/expenses?error=Amount must be a positive number.');
  }

  try {
    createExpense(req.user.userId, category.trim(), parsedAmount, comments ? comments.trim() : '');
    res.redirect('/expenses?success=Expense added.');
  } catch (error) {
    res.status(500).send('Unable to add expense.');
  }
});

app.get('/expenses/:id/edit', authenticate, (req, res) => {
  const expense = getExpenseById(req.params.id, req.user.userId);
  const expenses = getExpensesByUser(req.user.userId);
  if (!expense) {
    return res.status(404).send('Expense not found.');
  }

  res.render('expenses', {
    expenses,
    editingExpense: expense,
    error: null,
    success: null,
    user: req.user,
    summary: buildSummary(expenses),
    filters: { search: '', minAmount: '', maxAmount: '' }
  });
});

app.post('/expenses/:id', authenticate, (req, res) => {
  const expense = getExpenseById(req.params.id, req.user.userId);
  if (!expense) {
    return res.status(404).send('Expense not found.');
  }

  const { category, amount, comments } = req.body;
  if (!category || !amount) {
    return res.redirect(`/expenses/${req.params.id}/edit`);
  }

  const parsedAmount = Number(amount);
  if (Number.isNaN(parsedAmount) || parsedAmount <= 0) {
    return res.redirect(`/expenses/${req.params.id}/edit`);
  }

  try {
    updateExpense(req.params.id, req.user.userId, category.trim(), parsedAmount, comments ? comments.trim() : '');
    res.redirect('/expenses?success=Expense updated.');
  } catch (error) {
    res.status(500).send('Unable to update expense.');
  }
});

app.post('/expenses/:id/delete', authenticate, (req, res) => {
  try {
    deleteExpense(req.params.id, req.user.userId);
    res.redirect('/expenses?success=Expense deleted.');
  } catch (error) {
    res.status(500).send('Unable to delete expense.');
  }
});

app.get('/chart', authenticate, (req, res) => {
  const expenses = getExpensesByUser(req.user.userId);
  const totals = expenses.reduce((acc, expense) => {
    const category = expense.category.trim() || 'Uncategorized';
    acc[category] = (acc[category] || 0) + Number(expense.amount);
    return acc;
  }, {});

  const monthlyTotals = expenses.reduce((acc, expense) => {
    const date = new Date(expense.created_at.replace(' ', 'T') + 'Z');
    const year = date.getFullYear();
    const month = String(date.getMonth() + 1).padStart(2, '0');
    const key = `${year}-${month}`;
    acc[key] = (acc[key] || 0) + Number(expense.amount);
    return acc;
  }, {});

  const monthlyKeys = Object.keys(monthlyTotals).sort();
  const monthlyLabels = monthlyKeys.map((key) => {
    const [year, month] = key.split('-');
    return new Date(Number(year), Number(month) - 1).toLocaleString('en-IN', { month: 'short', year: 'numeric' });
  });
  const monthlyValues = monthlyKeys.map((key) => monthlyTotals[key]);

  const labels = Object.keys(totals);
  const values = Object.values(totals);
  const colors = [
    '#4f46e5', '#ec4899', '#f59e0b', '#10b981', '#3b82f6', '#ef4444', '#8b5cf6', '#14b8a6'
  ];

  res.render('chart', {
    labels: JSON.stringify(labels),
    values: JSON.stringify(values),
    colors: JSON.stringify(colors.slice(0, labels.length)),
    monthlyLabels: JSON.stringify(monthlyLabels),
    monthlyValues: JSON.stringify(monthlyValues),
    user: req.user
  });
});

initializeDb();
app.listen(PORT, () => {
  console.log(`Expense tracker running on http://localhost:${PORT}`);
});
