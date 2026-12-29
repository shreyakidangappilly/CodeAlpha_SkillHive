const express = require('express');
const db = require('./database');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cookieParser = require('cookie-parser');

const app = express();

// The secret key is created once and kept in secret.key (this file is never uploaded to GitHub)
const fs = require('fs');
if (!fs.existsSync('secret.key')) {
  fs.writeFileSync('secret.key', require('crypto').randomBytes(32).toString('hex'));
}
const SECRET_KEY = fs.readFileSync('secret.key', 'utf8');
const COOKIE = { httpOnly: true, sameSite: 'lax', maxAge: 7 * 24 * 60 * 60 * 1000 };

// ---------- MIDDLEWARE ----------
app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(express.static('public'));
app.set('view engine', 'ejs');
app.use(cookieParser());

// Clean what people type: text only, no outer spaces, not too long
app.use((req, res, next) => {
  for (const key in req.body || {}) {
    const value = typeof req.body[key] === 'string' ? req.body[key].trim() : '';
    if (value.length > 500) return res.status(400).send('That text is too long. Go back and shorten it.');
    req.body[key] = value;
  }
  next();
});

// ---------- AUTH MIDDLEWARE ----------
const authenticateToken = (req, res, next) => {
  const token = req.cookies.token;
  if (!token) return res.redirect('/login');
  jwt.verify(token, SECRET_KEY, (err, user) => {
    if (err) {
      res.clearCookie('token');
      return res.redirect('/login');
    }
    req.user = user;
    next();
  });
};

// ---------- UNREAD MESSAGE MIDDLEWARE ----------
app.use((req, res, next) => {
  const token = req.cookies.token;
  if (!token) {
    res.locals.unreadCount = 0;
    return next();
  }
  jwt.verify(token, SECRET_KEY, (err, decoded) => {
    if (err) {
      res.locals.unreadCount = 0;
      return next();
    }
    db.get(
      `SELECT (SELECT COUNT(*) FROM messages WHERE receiver_id = ? AND is_read = 0)
        + (SELECT COUNT(*) FROM likes JOIN posts ON posts.id = likes.post_id
           WHERE posts.user_id = ? AND likes.user_id != ? AND likes.seen = 0)
        + (SELECT COUNT(*) FROM followers WHERE following_id = ? AND seen = 0) AS count`,
      [decoded.id, decoded.id, decoded.id, decoded.id],
      (err, row) => {
        res.locals.unreadCount = row ? row.count : 0;
        next();
      }
    );
  });
});

// ---------- ROUTES ----------

// Landing
app.get('/', (req, res) => {
  const token = req.cookies.token;
  if (token) {
    return jwt.verify(token, SECRET_KEY, (err) => {
      if (err) {
        res.clearCookie('token');
        return res.render('landing');
      }
      res.redirect('/feed');
    });
  }
  res.render('landing');
});

// Register
app.get('/register', (req, res) => {
  if (req.cookies.token) return res.redirect('/feed');
  res.render('register', { error: null });
});

app.post('/register', async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) {
    return res.render('register', { error: 'Please fill in all fields.' });
  }
  if (!/^[A-Za-z0-9_]{3,20}$/.test(username) || password.length < 6) {
    return res.render('register', { error: 'Username: 3-20 letters, numbers or _. Password: at least 6 characters.' });
  }
  try {
    const hashedPassword = await bcrypt.hash(password, 10);
    db.run(
      `INSERT INTO users (username, password) VALUES (?, ?)`,
      [username.trim(), hashedPassword],
      function (err) {
        if (err) {
          return res.render('register', {
            error: 'That username is already taken. Try another.',
          });
        }
        const token = jwt.sign(
          { id: this.lastID, username: username.trim() },
          SECRET_KEY,
          { expiresIn: '7d' }
        );
        res.cookie('token', token, COOKIE);
        res.redirect('/complete-profile');
      }
    );
  } catch (e) {
    console.error(e);
    res.render('register', { error: 'Something went wrong. Try again.' });
  }
});

// Login
app.get('/login', (req, res) => {
  if (req.cookies.token) return res.redirect('/feed');
  res.render('login', { error: null });
});

app.post('/login', (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) {
    return res.render('login', { error: 'Please fill in all fields.' });
  }
  db.get(
    `SELECT * FROM users WHERE username = ?`,
    [username.trim()],
    async (err, user) => {
      if (err || !user) {
        return res.render('login', { error: 'Invalid username or password.' });
      }
      const match = await bcrypt.compare(password, user.password);
      if (!match) {
        return res.render('login', { error: 'Invalid username or password.' });
      }
      const token = jwt.sign(
        { id: user.id, username: user.username },
        SECRET_KEY,
        { expiresIn: '7d' }
      );
      res.cookie('token', token, COOKIE);
      res.redirect('/feed');
    }
  );
});

// Logout
app.get('/logout', (req, res) => {
  res.clearCookie('token');
  res.redirect('/login');
});

// Complete Profile
app.get('/complete-profile', authenticateToken, (req, res) => {
  db.get(`SELECT * FROM users WHERE id = ?`, [req.user.id], (err, user) => {
    if (err || !user) return res.redirect('/logout');
    res.render('complete-profile', { user, error: null });
  });
});

app.post('/complete-profile', authenticateToken, (req, res) => {
  const { bio, skills_offered, skills_wanted } = req.body;
  db.run(
    `UPDATE users SET bio = ?, skills_offered = ?, skills_wanted = ? WHERE id = ?`,
    [
      (bio || '').trim(),
      (skills_offered || '').trim(),
      (skills_wanted || '').trim(),
      req.user.id,
    ],
    (err) => {
      if (err) {
        return db.get(`SELECT * FROM users WHERE id = ?`, [req.user.id], (e, user) =>
          res.render('complete-profile', { user, error: 'Could not save. Try again.' })
        );
      }
      res.redirect('/feed');
    }
  );
});

// Feed
app.get('/feed', authenticateToken, (req, res) => {
  const query = `
    SELECT posts.*, users.username, users.skills_offered, users.skills_wanted,
    (SELECT COUNT(*) FROM comments WHERE post_id = posts.id) as comment_count,
    (SELECT COUNT(*) FROM likes WHERE post_id = posts.id) as like_count,
    (SELECT COUNT(*) FROM likes WHERE post_id = posts.id AND user_id = ?) as liked,
    (SELECT COUNT(*) FROM joins WHERE post_id = posts.id) as join_count,
    (SELECT COUNT(*) FROM joins WHERE post_id = posts.id AND user_id = ?) as joined
    FROM posts 
    JOIN users ON posts.user_id = users.id 
    ORDER BY posts.created_at DESC
  `;

  db.all(query, [req.user.id, req.user.id], (err, posts) => {
    if (err) { console.error(err); return res.send("Database error"); }

    db.all(
      `SELECT comments.*, users.username FROM comments JOIN users ON comments.user_id = users.id ORDER BY created_at ASC`,
      [],
      (err, allComments) => {
        db.get(`SELECT * FROM users WHERE id = ?`, [req.user.id], (err, currentUser) => {
          const postsWithComments = posts.map(post => ({
            ...post,
            comments: allComments.filter(c => c.post_id === post.id)
          }));
          res.render('feed', { user: currentUser, posts: postsWithComments || [] });
        });
      }
    );
  });
});

// Create Post
app.post('/post', authenticateToken, (req, res) => {
  const { title, content } = req.body;
  if (!title || !content) return res.redirect('/feed');
  db.run(
    `INSERT INTO posts (user_id, title, content, type) VALUES (?, ?, ?, ?)`,
    [req.user.id, title.trim(), content.trim(), req.body.type === 'challenge' ? 'challenge' : 'card'],
    (err) => {
      if (err) console.error(err);
      res.redirect('/feed');
    }
  );
});

// Edit / delete my own cards and comments (user_id check stops changing other people's)
app.post('/post/:id/edit', authenticateToken, (req, res) => {
  const title = (req.body.title || '').trim(), content = (req.body.content || '').trim();
  const back = () => res.redirect('/feed#post-' + encodeURIComponent(req.params.id));
  if (!title || !content) return back();
  db.run(`UPDATE posts SET title = ?, content = ? WHERE id = ? AND user_id = ?`,
    [title, content, req.params.id, req.user.id], back);
});

app.post('/post/:id/delete', authenticateToken, (req, res) => {
  const id = req.params.id;
  db.run(`DELETE FROM posts WHERE id = ? AND user_id = ?`, [id, req.user.id], function (err) {
    if (!err && this.changes) {
      ['comments', 'likes', 'joins'].forEach(t => db.run(`DELETE FROM ${t} WHERE post_id = ?`, [id]));
    }
    res.redirect('/feed');
  });
});

app.post('/comment-edit/:id', authenticateToken, (req, res) => {
  const content = (req.body.content || '').trim();
  if (!content) return res.redirect('/feed');
  db.run(`UPDATE comments SET content = ? WHERE id = ? AND user_id = ?`,
    [content, req.params.id, req.user.id], () => res.redirect('/feed'));
});

app.post('/comment-delete/:id', authenticateToken, (req, res) => {
  db.run(`DELETE FROM comments WHERE id = ? AND user_id = ?`,
    [req.params.id, req.user.id], () => res.redirect('/feed'));
});

// Followers / Following lists
app.get('/people/:username/:list', authenticateToken, (req, res) => {
  const { username, list } = req.params;
  if (list !== 'followers' && list !== 'following') return res.redirect('/feed');
  const [show, match] = list === 'followers' ? ['follower_id', 'following_id'] : ['following_id', 'follower_id'];
  db.get(`SELECT id, username FROM users WHERE username = ?`, [username], (err, owner) => {
    if (!owner) return res.redirect('/feed');
    db.all(`SELECT users.username FROM followers JOIN users ON users.id = followers.${show}
            WHERE followers.${match} = ? ORDER BY users.username`, [owner.id], (err, people) => {
      db.get(`SELECT * FROM users WHERE id = ?`, [req.user.id], (err, currentUser) => {
        res.render('people', { currentUser, owner, list, people: people || [] });
      });
    });
  });
});

// Profile
app.get('/profile/:username', authenticateToken, (req, res) => {
  const profileUsername = req.params.username;
  db.get(`SELECT * FROM users WHERE username = ?`, [profileUsername], (err, profileUser) => {
    if (err || !profileUser) return res.send("User not found");

    db.all(`SELECT * FROM posts WHERE user_id = ? ORDER BY created_at DESC`, [profileUser.id], (err, posts) => {
      db.get(`SELECT COUNT(*) as count FROM followers WHERE following_id = ?`, [profileUser.id], (err, followers) => {
        db.get(`SELECT COUNT(*) as count FROM followers WHERE follower_id = ?`, [profileUser.id], (err, following) => {
          db.get(`SELECT * FROM followers WHERE follower_id = ? AND following_id = ?`, [req.user.id, profileUser.id], (err, isFollowing) => {
            db.get(`SELECT * FROM users WHERE id = ?`, [req.user.id], (err, currentUser) => {
              res.render('profile', {
                currentUser,
                profileUser,
                posts: posts || [],
                followerCount: followers.count,
                followingCount: following.count,
                isFollowing: !!isFollowing
              });
            });
          });
        });
      });
    });
  });
});

// Follow / Unfollow
app.post('/follow/:id', authenticateToken, (req, res) => {
  const targetId = req.params.id;
  if (targetId == req.user.id) return res.redirect('/feed');

  db.get(`SELECT * FROM followers WHERE follower_id = ? AND following_id = ?`, [req.user.id, targetId], (err, row) => {
    if (row) {
      db.run(`DELETE FROM followers WHERE follower_id = ? AND following_id = ?`, [req.user.id, targetId], () => {
        res.redirect(req.get('Referer') || '/feed');
      });
    } else {
      db.run(`INSERT INTO followers (follower_id, following_id) VALUES (?, ?)`, [req.user.id, targetId], () => {
        res.redirect(req.get('Referer') || '/feed');
      });
    }
  });
});

// Add Comment
app.post('/comment/:postId', authenticateToken, (req, res) => {
  const postId = req.params.postId;
  const { content } = req.body;
  if (!content || content.trim() === '') return res.redirect(req.get('Referer') || '/feed');

  db.run(
    `INSERT INTO comments (post_id, user_id, content) VALUES (?, ?, ?)`,
    [postId, req.user.id, content.trim()],
    (err) => {
      if (err) console.error(err);
      res.redirect(req.get('Referer') || '/feed');
    }
  );
});

// Vouch (Like)
// Like / Unlike a card
app.post('/like/:postId', authenticateToken, (req, res) => {
  const ids = [req.user.id, req.params.postId];
  // The page's JavaScript asks for just the new count; otherwise reload the feed
  const back = () => {
    if (!req.get('X-Fetch')) return res.redirect('/feed#post-' + encodeURIComponent(req.params.postId));
    db.get(`SELECT COUNT(*) AS count, COALESCE(SUM(user_id = ?), 0) AS liked FROM likes WHERE post_id = ?`,
      ids, (err, row) => res.json(row));
  };
  db.run(`DELETE FROM likes WHERE user_id = ? AND post_id = ?`, ids, function (err) {
    if (err || this.changes) return back();
    db.run(`INSERT INTO likes (user_id, post_id) VALUES (?, ?)`, ids, back);
  });
});

// Join / leave a challenge
app.post('/join/:postId', authenticateToken, (req, res) => {
  const ids = [req.user.id, req.params.postId];
  const back = () => res.redirect('/feed#post-' + encodeURIComponent(req.params.postId));
  db.run(`DELETE FROM joins WHERE user_id = ? AND post_id = ?`, ids, function (err) {
    if (err || this.changes) return back();
    db.run(`INSERT INTO joins (user_id, post_id) SELECT ?, id FROM posts WHERE id = ? AND type = 'challenge'`, ids, back);
  });
});

// Skill Spin: jump to a random card from someone else
app.get('/spin', authenticateToken, (req, res) => {
  db.get(`SELECT id FROM posts WHERE user_id != ? AND type = 'card' ORDER BY RANDOM() LIMIT 1`,
    [req.user.id], (err, post) => res.redirect(post ? '/feed#post-' + post.id : '/feed'));
});

// Matches
app.get('/matches', authenticateToken, (req, res) => {
  db.get(`SELECT * FROM users WHERE id = ?`, [req.user.id], (err, currentUser) => {
    if (err || !currentUser) return res.redirect('/logout');

    const myWants = currentUser.skills_wanted ? currentUser.skills_wanted.toLowerCase().split(',').map(s => s.trim()) : [];
    const myOffers = currentUser.skills_offered ? currentUser.skills_offered.toLowerCase().split(',').map(s => s.trim()) : [];

    db.all(`SELECT * FROM users WHERE id != ?`, [req.user.id], (err, allUsers) => {
      if (err) return res.send("Database error");

      const matches = allUsers.map(otherUser => {
        const theirWants = otherUser.skills_wanted ? otherUser.skills_wanted.toLowerCase().split(',').map(s => s.trim()) : [];
        const theirOffers = otherUser.skills_offered ? otherUser.skills_offered.toLowerCase().split(',').map(s => s.trim()) : [];

        const theyWantWhatIHave = myOffers.filter(skill => theirWants.includes(skill));
        const theyHaveWhatIWant = myWants.filter(skill => theirOffers.includes(skill));
        const score = theyWantWhatIHave.length + theyHaveWhatIWant.length;

        return { user: otherUser, score, give: theyWantWhatIHave, get: theyHaveWhatIWant };
      })
      .filter(match => match.score > 0)
      .sort((a, b) => b.score - a.score);

      res.render('matches', { user: currentUser, matches });
    });
  });
});

// View Messages (Chat)
app.get('/messages/:userId', authenticateToken, (req, res) => {
  const otherUserId = req.params.userId;

  db.get(`SELECT * FROM users WHERE id = ?`, [otherUserId], (err, otherUser) => {
    if (!otherUser) return res.redirect('/feed');

    db.run(
      `UPDATE messages SET is_read = 1 WHERE sender_id = ? AND receiver_id = ? AND is_read = 0`,
      [otherUserId, req.user.id],
      () => {
        const chatQuery = `
          SELECT messages.*, users.username as sender_name 
          FROM messages 
          JOIN users ON messages.sender_id = users.id
          WHERE (sender_id = ? AND receiver_id = ?) OR (sender_id = ? AND receiver_id = ?)
          ORDER BY messages.created_at ASC
        `;
        db.all(chatQuery, [req.user.id, otherUserId, otherUserId, req.user.id], (err, messages) => {
          db.get(`SELECT * FROM users WHERE id = ?`, [req.user.id], (err, currentUser) => {
            res.render('messages', { currentUser, otherUser, messages: messages || [] });
          });
        });
      }
    );
  });
});

// Send Message
app.post('/messages/:userId', authenticateToken, (req, res) => {
  const receiverId = req.params.userId;
  const { content } = req.body;
  if (!content) return res.redirect(`/messages/${receiverId}`);

  db.run(
    `INSERT INTO messages (sender_id, receiver_id, content) VALUES (?, ?, ?)`,
    [req.user.id, receiverId, content],
    (err) => {
      if (err) console.error(err);
      res.redirect(`/messages/${receiverId}`);
    }
  );
});

// Plan a session: sends the date, time and call link (or place) as a chat message
app.post('/plan/:userId', authenticateToken, (req, res) => {
  const to = req.params.userId;
  const { date, time } = req.body;
  let where = req.body.where || '';
  if (!date || !time || !where) return res.redirect(`/messages/${encodeURIComponent(to)}`);
  if (where.startsWith('meet.google.com')) where = 'https://' + where;
  const nice = date.split('-').reverse().join('-');
  db.run(`INSERT INTO messages (sender_id, receiver_id, content) VALUES (?, ?, ?)`,
    [req.user.id, to, `📅 Session plan\nDate: ${nice}\nTime: ${time}\nWhere: ${where}`],
    () => res.redirect(`/messages/${encodeURIComponent(to)}`));
});

// Inbox: chats (newest message first) and likes on my posts
app.get('/inbox', authenticateToken, (req, res) => {
  const me = req.user.id;
  const chats = `
    SELECT m.*, u.username AS other_username, u.id AS other_user_id, MAX(m.id) AS last_id,
      SUM(CASE WHEN m.receiver_id = ? AND m.is_read = 0 THEN 1 ELSE 0 END) AS unread
    FROM messages m
    JOIN users u ON u.id = CASE WHEN m.sender_id = ? THEN m.receiver_id ELSE m.sender_id END
    WHERE m.sender_id = ? OR m.receiver_id = ?
    GROUP BY u.id
    ORDER BY last_id DESC`;
  const likesQuery = `
    SELECT likes.seen, likes.post_id, users.username, posts.title
    FROM likes
    JOIN posts ON posts.id = likes.post_id
    JOIN users ON users.id = likes.user_id
    WHERE posts.user_id = ? AND likes.user_id != ?
    ORDER BY likes.rowid DESC LIMIT 20`;

  const followsQuery = `
    SELECT followers.seen, users.username
    FROM followers JOIN users ON users.id = followers.follower_id
    WHERE followers.following_id = ?
    ORDER BY followers.rowid DESC LIMIT 20`;

  db.all(chats, [me, me, me, me], (err, conversations) => {
    if (err) console.error(err);
    db.all(likesQuery, [me, me], (err, likes) => {
      if (err) console.error(err);
      db.all(followsQuery, [me], (err, follows) => {
      db.run(`UPDATE followers SET seen = 1 WHERE following_id = ?`, [me]);
      db.run(`UPDATE likes SET seen = 1 WHERE post_id IN (SELECT id FROM posts WHERE user_id = ?)`, [me], () => {
        db.get(`SELECT * FROM users WHERE id = ?`, [me], (err, currentUser) => {
          // the likes are now seen, so only unread messages stay in the red number
          res.locals.unreadCount = (conversations || []).reduce((n, c) => n + c.unread, 0);
          res.render('inbox', { currentUser, conversations: conversations || [], likes: likes || [], follows: follows || [] });
        });
      });
      });
    });
  });
});

// ---------- START ----------
const PORT = 3000;
app.listen(PORT, () =>
  console.log(`✅ SkillHive running at http://localhost:${PORT}`)
);