import dotenv from "dotenv";
dotenv.config();
import express from "express";
import bodyParser from "body-parser";
import pg from "pg";
import bcrypt from "bcrypt";

import session from "express-session";
import passport from "passport";
import passportLocal from "passport-local";
import flash from "connect-flash";

import { Strategy as GoogleStrategy } from "passport-google-oauth20";
// (folosit doar pentru ORM Object-Relational Mapping)
import pgHstore from "pg-hstore";
// (folosit doar pentru ORM Object-Relational Mapping)
import { Sequelize, DataTypes, INTEGER, Model } from "sequelize";
// console.log(process.env.NAME);
const LocalStrategy = passportLocal.Strategy;
const app = express();
const port = 3000;

//!1. Configurare Sequelize
const sequelize = new Sequelize(
  process.env.DATABASE,
  process.env.USER,
  process.env.PASSWORD,
  { host: process.env.HOST, dialect: "postgres" }
);

//!2.Definire model User
const User = sequelize.define(
  "User",
  {
    id: {
      type: DataTypes.INTEGER,
      autoIncrement: true,
      primaryKey: true,
    },
    email: {
      type: DataTypes.STRING(45),
      unique: true,
      allowNull: false,
    },
    password: {
      type: DataTypes.STRING(60),
    },
    created_at: {
      type: DataTypes.DATE,
      defaultValue: Sequelize.NOW,
    },
    last_login: {
      type: DataTypes.DATE,
      allowNull: true,
    },
    google_id: {
      type: DataTypes.STRING(30),
    },
  },
  {
    tableName: "users",
    timestamps: false,
  }
);

const Secrets = sequelize.define(
  "Secrets",
  {
    id: {
      type: DataTypes.INTEGER,
      autoIncrement: true,
      primaryKey: true,
    },
    users_id: {
      type: DataTypes.INTEGER,
      references: {
        model: User,
        key: "id",
      },
    },
    secret: {
      type: DataTypes.STRING(150),
    },
    created_at: {
      type: DataTypes.DATE,
      defaultValue: sequelize.NOW,
    },
  },
  { tableName: "secrets", timestamps: false }
);

app.use(
  session({
    secret: "THIS IS A SECRET",
    resave: false,
    saveUninitialized: false,
    cookie: { secure: false },
  })
);

User.hasMany(Secrets, { foreignKey: "users_id", onDelete: "CASCADE" });
Secrets.belongsTo(User, { foreignKey: "users_id" });

app.use(passport.initialize());
app.use(passport.session());
//middleware pentru a trimite nesaje catre views
app.use(flash());
app.use((req, res, next) => {
  res.locals.errorMessage = req.flash("error");
  res.locals.successMessage = req.flash("success");
  0;
  next();
});

//!3. Strategia Locala cu sequelize
passport.use(
  new LocalStrategy(
    { usernameField: "email" },
    async (email, password, done) => {
      try {
        const user = await User.findOne({ where: { email } });
        if (!user) return done(null, false, { message: "user not found" });
        if (!user.password)
          return done(null, false, {
            message: "email might be already registered with google OAuth",
          });
        const match = bcrypt.compare(password, user.password);
        if (!match) return done(null, false, { message: "wrong password" });
        return done(null, user);
      } catch (err) {
        return done(err);
      }
    }
  )
);

passport.serializeUser((user, done) => {
  done(null, user.id);
});

passport.deserializeUser(async (id, done) => {
  try {
    const user = await User.findByPk(id);
    done(null, user);
  } catch (err) {
    done(err);
  }
});

//!4. Strategia Google cu sequelize
passport.use(
  new GoogleStrategy(
    {
      clientID: process.env.CLIENT_ID,
      clientSecret: process.env.CLIENT_SECRET,
      callbackURL: "http://localhost:3000/auth/google/secrets",
      userProfileURL: "https://www.googleapis.com/oauth2/v3/userinfo",
    },
    async (accessToken, refreshToken, profile, next) => {
      console.log("LOGING WITH GOOFLE PROFILE: ", profile);
      try {
        const [user, created] = await User.findOrCreate({
          where: { google_id: profile.id },
          defaults: { email: profile.emails[0].value },
        });
        return next(null, user);
      } catch (err) {
        return next(err);
      }
    }
  )
);

const createUser = async (email, password) => {
  try {
    const normalizedEmail = email.trim();
    const salt = parseInt(process.env.SALT);
    const hashedPassword = await bcrypt.hash(password, salt);

    const [user, created] = await User.findOrCreate({
      where: { email: normalizedEmail },
      defaults: { password: hashedPassword },
    });
    return created ? user : null; // dacă e creat, returnează user, altfel null
  } catch (error) {
    throw error; // trimite mai departe eroarea
  }
};

app.use(express.static("public"));
app.set("view engine", "ejs");
app.use(bodyParser.urlencoded({ extended: true }));

app.get("/", (req, res) => {
  res.status(200).render("home.ejs");
});

app.get("/login", (req, res) => {
  res.status(200).render("login");
});

app.get("/register", (req, res) => {
  res.status(200).render("register");
});

app.post("/register", async (req, res) => {
  const email = req.body.email;
  const password = req.body.password;
  try {
    const user = await createUser(email, password);
    if (!user) {
      return res.status(400).send("Eroare la inregistrare");
    }
    req.login(user, (err) => {
      if (err) return next(err);
      console.log(`Utilizator înregistrat: ${email}`);
      return res.redirect("secrets");
    });
  } catch (err) {
    console.error("eroare la autentificare: ", err);
    res.status(500).send("Eroare server");
  }
});

app.post(
  "/login",
  passport.authenticate("local", {
    successRedirect: "/secrets",
    failureRedirect: "/login",
    failureFlash: true,
  })
);

app.get(
  "/auth/google",
  passport.authenticate("google", { scope: ["profile", "email"] })
);

app.get(
  "/auth/google/secrets",
  passport.authenticate("google", {
    successRedirect: "/secrets",
    failureRedirect: "/login",
  })
);

app.get("/secrets", async (req, res) => {
  if (req.isAuthenticated()) {
    try {
      const foundSecret = await Secrets.findAll({
        where: {
          secret: { [Sequelize.Op.ne]: null },
        },
        include: [{ model: User, attributes: ["email"] }],
      });
      res.status(200).render("secrets", { secrets: foundSecret });
    } catch (err) {
      console.error("Eroare la găsirea secretelor:", err);
      res.status(500).send("Eroare internă server");
    }
  } else {
    res.status(400).redirect("login");
  }
});

app.get("/logout", (req, res, next) => {
  req.logout((err) => {
    if (err) return next(err);
    res.status(302).redirect("/");
  });
});

app.get("/submit", (req, res) => {
  if (req.isAuthenticated()) {
    res.status(200).render("submit");
  } else {
    res.status(400).redirect("login");
  }
});

app.post("/submit", async (req, res) => {
  if (!req.isAuthenticated()) {
    res.status(401).redirect("login");
  }
  const submittedSecret = req.body.secret;

  try {
    await Secrets.create({
      users_id: req.user.id,
      secret: submittedSecret,
    });
    res.redirect("secrets");
  } catch (err) {
    console.error("Eroare la salvarea secretului:", err);
    res.status(500).send("Eroare la salvarea secretului.");
  }
});

app.listen(port, () => {
  console.log(`Server is running on port ${port}`);
});
