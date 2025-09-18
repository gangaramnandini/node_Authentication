require("dotenv").config();
const express = require("express");
const session = require("express-session");
const bcrypt = require("bcrypt");
const db = require("./db");
const path = require("path");

const app = express();
app.use(express.urlencoded({ extended: true }));
app.set("view engine", "ejs");
app.set("views", path.join(__dirname, "views"));



// Session setup

app.use(session({
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: { secure: false } 
}));


// Home Route

app.get("/", (req, res) => {
    res.render("home", { user: req.session.user });
});

// Register Route


app.get("/register", (req, res) => {
    res.render("register"); 
});



app.post("/register", async (req, res) => {
    const { username, password } = req.body;
    const hashedPassword = await bcrypt.hash(password, 10);

    db.query("INSERT INTO users (username, password) VALUES (?, ?)",
        [username, hashedPassword],
        (err) => {
            if (err) return res.send("Error registering user");
            res.redirect("/login");
        }
    );
});

// Login page

app.get("/login", (req, res) => {
    res.render("login"); 
});


app.post("/login", (req, res) => {
    const { username, password } = req.body;

    db.query("SELECT * FROM users WHERE username = ?", [username], async (err, results) => {
        if (err || results.length === 0) {
            return res.send("Invalid username or password");
        }

        const user = results[0];
        const match = await bcrypt.compare(password, user.password);

        if (!match) return res.send("Invalid username or password");

        req.session.user = { id: user.id, username: user.username };
        res.redirect("/");
    });
});

// Logout Route

app.get("/logout", (req, res) => {
    req.session.destroy(err => {
        if (err) return res.send("Error logging out");
        res.redirect("/");
    });
});
const port=process.env.PORT;
app.listen(port, () => {
    console.log(`Server running at http://localhost:${process.env.PORT}`);
});
