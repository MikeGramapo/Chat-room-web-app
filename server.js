
/*
    NAME
        server.js - Main server file for secure web chatroom app with Express and
        Socket.io handling

    DESCRIPTION
        Hosts an encrypted chatroom with session-based authentication,
        routes for login/logout/account creation, and secure end-to-end messaging via sockets.
        Implements secure headers, request rate limiting, and session hijack protection.
        Uses Socket.io for real-time room-based communication.
*/

const express = require('express');
const path = require('path');
const app = express();
const http = require('http');

const db = require('./db');
const bcrypt = require('bcrypt');

//const http = require('http').createServer(app); // shared server instance

const rateLimit = require('express-rate-limit');
/*rate limiting to prevent DDoS attacks which stops attacker from flodding system
with more requests then can be handled
*/
const limiter = rateLimit({
  windowMs: 10 * 1000, // 10 seconds
  max: 30,             // Max 30 requests per IP
  message: 'Too many requests!'
});
app.use(limiter);

//helmet sets secure headers
const helmet = require('helmet');
app.use(
  helmet.contentSecurityPolicy({
    useDefaults: true,
    directives: {
      'script-src': ["'self'"] // allow scripts only from same origin, no 'unsafe-inline'
    }
  })
);

// Serve static files from root & middleware
app.use(express.static(path.join(__dirname, 'public')));

// Pug setup
app.set('view engine', 'pug');
app.set('views', path.join(__dirname, 'views'));
app.use(express.urlencoded({extended: true})) //allows app to use url encoded params


//server creation
const server = http.createServer(app)

/*
Sessions store user data across multiple requests
HTTP is stateless by default, meaning that each request is independent, which sessions change
Sessions remember who the user is between page loads, form submissions, and other site activity
*/
const session = require('express-session');
const { Cipher } = require('crypto');
app.use(session({
  secret: process.env.SECRET,
  resave: false,
  saveUninitialized: false
}));

/*
Restrict allowed origins for socket.io to prevent cross-site
socket hijack
*/
const io = require('socket.io')(server, { //creates server at port 3000
    cors: {
      origin: "http://localhost:3000", //lock to my app only
      methods: ["GET", "POST"]
    }
  });
  

const rooms = {}

/*
    GET /room-init.js

    NAME
        GET /room-init.js - Sends session-bound room/username variables as JS

    SYNOPSIS
        app.get('/room-init.js', handler)

    DESCRIPTION
        Validates session and room presence. Sends back JavaScript snippet with embedded variables.

    RETURNS
        JavaScript response setting window.roomName and window.username
*/
app.get('/room-init.js', (req, res) => {
  if (!req.session.username || !req.query.room) {
    return res.status(403).send('// invalid init');
  }

  res.setHeader('Content-Type', 'application/javascript');
  //prevents a bug where all users have the same name in a chat by stopping cacheing
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, private');
  res.send(`
    window.roomName = ${JSON.stringify(req.query.room)};
    window.username = ${JSON.stringify(req.session.username)};
  `);
});

/*
    GET /

    NAME
        GET / - Root chatroom page

    SYNOPSIS
        app.get('/', handler)

    DESCRIPTION
        Redirects to login if no session. Otherwise renders room index.

    RETURNS
        Rendered index2.pug with rooms and username
*/
app.get('/', (req, res) => {
    if (!req.session.username) return res.redirect('/login');
    res.render('index2', {
        rooms,
        username: req.session.username
    });
});


/*
    POST /login

    NAME
        POST /login - Authenticates a user and starts a session

    SYNOPSIS
        app.post('/login', handler)

    DESCRIPTION
        Verifies username/password from database. If already logged in elsewhere,
        terminates old session.

    RETURNS
        Redirects to home or displays 'Invalid login.'
*/
const activeSessions = new Map(); 

app.post('/login', async (req,res) => {
    const { username, password } = req.body;
  const [users] = await db.pool.query('SELECT * FROM user_list WHERE username = ?', [username]);
  if (users.length === 0) return res.send('Invalid login.');

  const user = users[0];
  const valid = await bcrypt.compare(password, user.passwrd_hash);
  // V replaces with appending statement to screen??
  if (!valid) return res.send('Invalid login.');

  const existingSessionID = activeSessions.get(username);
  //if a user is already logged in elsewhere
  //this forces logout on previous tab
  if (existingSessionID && existingSessionID !== req.sessionID) {
    const sessionStore = req.sessionStore;
    sessionStore.destroy(existingSessionID, (err) => {
      if (err) console.warn('Failed to destroy previous session', err);
    });
  }

  req.session.userId = user.id;
  req.session.username = user.username;
  //append session to Map
  activeSessions.set(username,req.sessionID)
  res.redirect('/');
})

/*
    GET /logout

    NAME
        GET /logout - Destroys user session and logs out

    SYNOPSIS
        app.get('/logout', handler)

    DESCRIPTION
        Clears session and activeSessions map

    RETURNS
        Redirects to /login
*/
app.get('/logout', (req, res) => {
    const username = req.session.username;
  
    req.session.destroy((err) => {
      if (err) {
        console.error('Session destruction failed:', err);
        return res.status(500).send("Couldn't log you out.");
      }
  
      //clear active session 
      activeSessions.delete(username);
  
      res.redirect('/login');
    });
  });

//GET /login - Renders login page
app.get('/login', (req,res) => {
    res.render('login');
})

/*
    POST /create

    NAME 
       POST /create - creates a user account if certain conditions are met

    SYNOPSIS
       app.post('/create', handler)

    DESCRIPTION
       Adds a new user account to the database if username information is unique
 */
app.post('/create', async (req,res) => {
    const { username, password } = req.body;
  const [existing] = await db.pool.query('SELECT id FROM user_list WHERE username = ?', [username]);
  if (existing.length > 0) return res.send('Username already taken.');

  const hash = await bcrypt.hash(password, 12);
  await db.createUser(username, hash);
  res.redirect('/login');
})

//GET /create - Renders account creation page
app.get('/create', (req,res) => {
    res.render('create');
})

/*
    POST /room

    NAME 
        POST /room - creates a room

    SYNOPSIS
        app.post('/room', handler)

    DESCRIPTION
        creates a new room by an inputted name and redirects user to it
 */
app.post('/room', (req,res) => {
    if (rooms[req.body.room] != null) {
        return res.redirect('/')
    }
    //adds the room to rooms object
    //has an empty users object
    rooms[req.body.room] = {users: {}}
    console.log(req.body.room, "room created");
    io.emit('update-room-list',getRoomList())
    res.redirect(req.body.room)
    io.emit('update-room-list', getRoomList());  
    //send message that room new was created
    io.emit('room-created',req.body.room)
})

//GET /:room - redirects users from index to a given room if it is valid or '/' otherwise
app.get('/:room', (req,res) => {
    if (rooms[req.params.room]==null) {
        //if room doesn't exist, redirect to homepage
        return res.redirect('/')
    }
    //Login validation
    if (!req.session.username) {
        console.log("no username, redirecting to login page");
        return res.redirect('/login');
      }
    console.log("going to to room",req.params.room);
      
    res.render('room', {
        roomName: req.params.room,
        username: req.session.username
    });
    io.emit('update-room-list', getRoomList());
})


//Socket.io: Chat room setup and management, every user gets their own socket
io.on('connection', socket => {
  //when a user loads in they get the correct list
  io.emit('update-room-list', getRoomList());  
  const usernameToSocketId = new Map();

  socket.on('create-room', roomName => {
    io.emit('update-room-list', getRoomList());  
    if (!rooms[roomName]) {
      rooms[roomName] = { users: {} };
      console.log(`Room "${roomName}" created by socket`);
      io.emit('update-room-list', getRoomList());
    }
  });

  socket.on('new-user',(room,name) => {
        //room validation
        if (!rooms[room]) {
            console.warn(`Room "${room}" does not exist.`);
            return;
        }

        // If someone is trying to connect with a username already in use
        const existingSocketId = usernameToSocketId.get(name);
        if (existingSocketId && existingSocketId !== socket.id) {
          // Disconnect previous user if needed
          const previousSocket = io.sockets.sockets.get(existingSocketId);
          if (previousSocket) {
            previousSocket.emit('kick');
            previousSocket.disconnect(true);
          }
          console.log(`Duplicate login detected. Previous socket kicked: ${existingSocketId}`);
        }

        usernameToSocketId.set(name, socket.id);
        socket.username = name;
        
        console.log(`new user: ${name}, connected to room: ${room}`)
        //sends user to room
        socket.join(room)
        rooms[room].users[socket.id] = name
        socket.to(room).emit('user-connected',{
          name,
          socketId: socket.id
        });
        // Broadcast a signal to all clients in the room to resend public keys to the new user
        io.to(room).emit('request-public-keys', { newUserSocketId: socket.id });
        //socket.broadcast.emit('user-connected', {message: message, name: users[socket.id]})
    })

    socket.on('disconnect', () => {
      io.emit('update-room-list', getRoomList());  

      getUserRooms(socket).forEach(room => {
            const username = rooms[room].users[socket.id];
            socket.to(room).emit('user-disconnected',rooms[room].users[socket.id])

            //remove user if it matches this socket
            if (usernameToSocketId.get(username) === socket.id) {
              usernameToSocketId.delete(username);
            }

            delete rooms[room].users[socket.id]  
            //debug
            console.log(`A user has disconnected from ${room}`);

            //deletes a room if no users are in it
            if (Object.keys(rooms[room].users).length === 0) {
              delete rooms[room];
              console.log(`Room "${room}" deleted because it became empty.`);
              io.emit('room-deleted', room); //notify all clients to remove from list
              io.emit('update-room-list', getRoomList());  
            } else {
              //update index
              io.emit('update-room-list',getRoomList())
            }
        })
    })

    //everytime someone connects, the server sends them this message
    //socket.emit('chat-message','Hello world')

    //handle message
    socket.on('send-chat-message',(room,message) => {
        if (!rooms[room] || !rooms[room].users) {
            console.warn(`Attempt to send message to non-existent room: "${room}"`);
            return;
        }
    
        const sender = rooms[room].users[socket.id];
        if (!sender) {
            console.warn(`Unknown sender in room "${room}"`);
            return;
        }
    
        //message is actually sent
        socket.to(room).emit('chat-message', {
            name: sender,
            //message: message,
            ciphertext: message.ciphertext,
            iv: message.iv
        });
    })

    // socket receives public key and broadcasts it to other users in room
    socket.on('public-key', ({ room, name, key, fromSocketId }) => {
      for (const [id, user] of Object.entries(rooms[room]?.users || {})) {
        if (id !== socket.id) {
          io.to(id).emit('receive-public-key', {
            name,
            key,
            fromSocketId
          });
        }
      }
    });

    socket.on('send-aes-key', ({ toSocketId, fromSocketId, encryptedKey }) => {
      io.to(toSocketId).emit('receive-aes-key', { fromSocketId, encryptedKey });
    });
    
    socket.on('request-user-list', (room) => {
      if (!rooms[room]) return;
      const users = Object.values(rooms[room].users);
      io.to(socket.id).emit('user-list-response', users);
    });

    //for kick command
    socket.on('kick-user', ({ room, target, issuer }) => {
      if (!rooms[room]) return;
    
      const users = rooms[room].users;
      const targetSocketId = Object.keys(users).find(id => users[id] === target);
      
      if (!targetSocketId) {
        io.to(socket.id).emit('chat-message', {
          name: 'Server',
          ciphertext: [/* dummy */],
          iv: [/* dummy */],
          error: `User ${target} not found.`
        });
        return;
      }
    
      // Disconnect target
      io.to(targetSocketId).emit('kick');
      io.sockets.sockets.get(targetSocketId)?.disconnect(true);
    
      console.log(`User ${target} kicked by ${issuer}`);
    });
    /*
    socket.on('send-aes-key', ({room, to, from, encryptedKey}) => {
      for (const [id, user] of Object.entries(rooms[room]?.users || {})) {
        if (user === to) {
          io.to(id).emit('receive-aes-key', {from, encryptedKey});
        }
      }
    })
    */
})

server.listen(3000, () => console.log("Server running on http://localhost:3000"));
//hello\

/*
    NAME
        getUserRooms

    SYNOPSIS
        Passed a socket

    DESCRIPTION
        Get a list of rooms a socket is in

    RETURNS
        An array

*/
function getUserRooms(socket) {
    //return all of the rooms that users are in
    //this line v converts object into an array to use
    return Object.entries(rooms).reduce((names, [name, room]) => {
        if(room.users[socket.id] != null) {
            names.push(name)
        }
        return names
    }, [])
}

/*
    NAME
        getRoomList
      
    SYNOPSIS
        No args passed

    DESCRIPTION
        Get a list of rooms that exist on the return

    RETURNS 
        A map
*/
function getRoomList() {
  return Object.entries(rooms).map(([roomName, roomData]) => ({
    name: roomName,
    count: Object.keys(roomData.users).length
  }));
}