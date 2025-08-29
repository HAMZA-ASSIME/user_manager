const mysql = require('mysql2');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
require('dotenv').config();

// Connect to MySQL
const db = mysql.createConnection({
    host: process.env.DB_HOST,
    user: process.env.DB_USER,
    password: process.env.DB_PASSWORD,
    database: process.env.DB_NAME
});

db.connect((err) => {
    if (err) throw err;
    console.log('Connected to MySQL database');
});

// ---------------- REGISTER ----------------
exports.register = (req, res) => {
    const { email, password, full_name, role } = req.body;

    if (!email || !password) {
        return res.status(400).json({ message: 'Email and password are required' });
    }

    // Validate role
    const validRoles = ['user', 'admin'];
    const userRole = validRoles.includes(role) ? role : 'user';

    const hashedPassword = bcrypt.hashSync(password, 8);

    const sql = "INSERT INTO users (email, password, full_name, role) VALUES (?, ?, ?, ?)";
    db.query(sql, [email, hashedPassword, full_name || null, userRole], (err, result) => {
        if (err) {
            console.error('Register error:', err); // Log full error in terminal
            if (err.code === 'ER_DUP_ENTRY') {
                return res.status(400).json({ message: 'Email already exists' });
            }
            return res.status(500).json({ message: 'Database error', error: err.sqlMessage });
        }
        res.json({ message: 'User registered successfully', userId: result.insertId });
    });
};


// ---------------- LOGIN ----------------
exports.login = (req, res) => {
    const { email, password } = req.body;

    if (!email || !password) {
        return res.status(400).json({ message: 'Email and password are required' });
    }

    const sql = "SELECT * FROM users WHERE email = ?";
    db.query(sql, [email], (err, results) => {
        if (err) return res.status(500).json({ message: 'Server error', error: err });
        if (results.length === 0) return res.status(404).json({ message: 'User not found' });

        const user = results[0];

        const passwordIsValid = bcrypt.compareSync(password, user.password);
        if (!passwordIsValid) {
            return res.status(401).json({ message: 'Invalid password' });
        }

        // Create JWT token
        const token = jwt.sign(
            { id: user.id, email: user.email, role: user.role },
            process.env.JWT_SECRET,
            { expiresIn: '1h' }
        );

        res.json({ message: 'Login successful', token });
    });
};

// ---------------- GET ALL USERS (Protected) ----------------
exports.getUsers = (req, res) => {
    const sql = "SELECT id, email, full_name, role, created_at, updated_at FROM users";
    db.query(sql, (err, results) => {
        if (err) return res.status(500).json({ message: 'Server error', error: err });
        res.json(results);
    });
};

// ---------------- DELETE USER (Protected) ----------------
exports.deleteUser = (req, res) => {
    const { id } = req.params;
    const sql = "DELETE FROM users WHERE id = ?";
    db.query(sql, [id], (err, result) => {
        if (err) return res.status(500).json({ message: 'Server error', error: err });
        if (result.affectedRows === 0) return res.status(404).json({ message: 'User not found' });
        res.json({ message: 'User deleted successfully' });
    });
};
