/*
    NAME
        room_script.js

    DESCRIPTION
        client side logic for chat rooms, includes E2EE, all message handling, commands.
*/
if (!window.roomName || !window.username) {
  console.warn("Not in a room — skipping socket setup. This shouldn't show at all, indicates large problem.");
}
else {
  console.log("roomname: ",window.roomName,"  username: ",window.username)
}
//get socket at location where server is hosting it
const socket = io('http://localhost:3000')
const roomName = window.roomName;
const username = window.username;


//element definitions
const messageContainer = document.getElementById('message-container')
const messageForm = document.getElementById('send-container')
const messageInput = document.getElementById('message-input')
const exitLink = document.getElementById('exit-room');

//all of this is underneath this if statement so that it doesn't run unless client is in a room

//for /count command
let messageSendCount = 0;

//for user list command, fetches list from server
socket.on('user-list-response', async users => {
  appendMessage(`SERVER: Users in room: ${users.join(', ')}`, true, 'command-output');

  //if theres one person in the room, generate new key
  if (users.length === 1 && users[0] === username && aesRoomKey ) {
    console.log("only user remaining in room, generating new AES key");
    aesRoomKey = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 },
      true,
      ['encrypt', 'decrypt'])
  }
});

//for kick command, redirects a user to index page
socket.on('kick', () => {
  alert("You were kicked from the room.");
  window.location.href = "/";
});

/*
for E2E encryption of messages
encryption is handled on client side
no one can read the encryption key unless they have the RSA key, messages are only decrypted in brwsr (client end)
how it work:
1. when client enters room they generate RSA keypair
2. client sends public key
3. others send client AES key encrypted with RSA key
4. all future messages are AES encrypted
*/


// Key state vars
let rsaKeyPair; //consists of public and private key
//Aes Room Key is created by first user in the room and then passed to any new users
let aesRoomKey; 
let hasRoomKey = false;
const knownPublicKeys = new Map(); // socketId => CryptoKey

/*
 * generateRSAKeypair() generateRSAKeypair()
 *
 * NAME
 *     generateRSAKeypair - Generates an RSA key pair on the client.
 *
 * SYNOPSIS
 *     async function generateRSAKeypair()
 *
 * DESCRIPTION
 *     This function initializes `rsaKeyPair` by generating a 2048-bit
 *     RSA-OAEP keypair. The public key is exported and sent via socket.
 *
 * RETURNS
 *     None. Emits 'public-key' socket event to server.
 */
async function generateRSAKeypair() {
  rsaKeyPair = await crypto.subtle.generateKey(
    { name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
    true,
    ['encrypt', 'decrypt']
  );
  const exportedKey = await crypto.subtle.exportKey('spki', rsaKeyPair.publicKey);
  //so that receive can decrypt it properly.
  const base64Key = btoa(String.fromCharCode(...new Uint8Array(exportedKey)));
  socket.emit('public-key', { 
    room: roomName, 
    name: username, 
    key: base64Key,
    fromSocketId: socket.id });
}

/*
 * createAndSendAESKey() createAndSendAESKey()
 *
 * NAME
 *     createAndSendAESKey - Creates or reuses AES key, encrypts with RSA, sends.
 *
 * SYNOPSIS
 *     async function createAndSendAESKey(toSocketId)
 *         toSocketId --> Socket ID of the recipient client.
 *
 * DESCRIPTION
 *     Generates a new AES-GCM key if not yet created, exports raw bytes,
 *     encrypts it with the recipient’s RSA key, and emits it.
 *
 * RETURNS
 *     None. Emits 'send-aes-key' socket event.
 */
async function createAndSendAESKey(toSocketId) {
  console.log("SocketId from createandsendkeyfunc:", socket.id)
  const publicKey = knownPublicKeys.get(toSocketId);
  if (!publicKey) {
    //debug
    console.warn(`no public key was found for socket: ${toSocketId}`)
    return;
  }
  
  
  if (!aesRoomKey) {
    aesRoomKey = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
    console.log("First user: AES key created");
  }
  
  //try catch block for debugging
  try {
    const rawKey = await crypto.subtle.exportKey('raw', aesRoomKey);

    const encryptedKey = await crypto.subtle.encrypt(
      { name: 'RSA-OAEP' },
      publicKey,
      rawKey
    );
    //const base64Key = btoa(String.fromCharCode(...new Uint8Array(encryptedKey))) 

    socket.emit('send-aes-key', {
      toSocketId,
      fromSocketId: socket.id,
      encryptedKey: Array.from(new Uint8Array(encryptedKey))
    });
  } catch (err) {
    console.error("Failed to encrypt AES key for", toSocketId, err);
  }
}

// --- 5. Receive public key ---
/*
every time another user's key is received its saved and an encrypted AES key is sent back
*/
socket.on('receive-public-key', async ({ name, key, fromSocketId }) => {
  if (fromSocketId === socket.id) return;

  try {
    let binary;

    if (typeof key === 'string') {
      binary = Uint8Array.from(atob(key), c => c.charCodeAt(0));
    } else if (Array.isArray(key)) {
      binary = new Uint8Array(key);
    } else {
      throw new Error("Invalid public key format");
    }

    const importedKey = await crypto.subtle.importKey(
      'spki',
      binary,
      { name: 'RSA-OAEP', hash: 'SHA-256' },
      true,
      ['encrypt']
    );

    if (!(importedKey instanceof CryptoKey)) {
      throw new Error("Failed to import valid CryptoKey");
    }

    knownPublicKeys.set(fromSocketId, importedKey);
    console.log(`Stored public key for ${name} (${fromSocketId})`);

    if (aesRoomKey) {
      await createAndSendAESKey(fromSocketId);
    }

  } catch (err) {
    console.error(`Public key import failed from ${name} (${fromSocketId}):`, err);
  }
});


/* --- 6. Receive encrypted AES key ---
decrypt with RSA private key to get AES key for this room
*/
socket.on('receive-aes-key', async ({ fromSocketId, encryptedKey }) => {
  try {
    const encryptedBuf = new Uint8Array(encryptedKey);
    const rawKey = await crypto.subtle.decrypt({ name: 'RSA-OAEP' }, rsaKeyPair.privateKey, encryptedBuf);
  
    aesRoomKey = await crypto.subtle.importKey(
      'raw',
       rawKey,
      { name: 'AES-GCM' },
      false,
      ['encrypt', 'decrypt']
    );
    if (aesRoomKey) {
      console.log('aes key not null');
    }
    hasRoomKey = true;
    console.log("AES key received from", fromSocketId);
  } catch (e) {
    console.error(`failed to import AES key from: ${fromSocketId}` ,e);
  }
});

// --- 7. Handle request for public key rebroadcast ---
socket.on('request-public-keys', ({ newUserSocketId }) => {
  if (!rsaKeyPair || !roomName || !username) {
    console.log('RSA key pair or room/username is undefined');
    return;
  };
  //Array.from(new Uint8Array(exportedKey))
  crypto.subtle.exportKey('spki', rsaKeyPair.publicKey).then(exportedKey => {
    const base64Key = btoa(String.fromCharCode(...new Uint8Array(exportedKey)));
    socket.emit('public-key', {
      room: roomName,
      name: username,
      key: btoa(String.fromCharCode(...new Uint8Array(exportedKey))),
      fromSocketId: socket.id
    });
  });
});



/*
    NAME
        encryptMessage - Encrypts message string using AES-GCM.
 
    SYNOPSIS 
        async function encryptMessage(message)
        message --> Plaintext string message to encrypt.
 
    DESCRIPTION
        Uses the current `aesRoomKey` to encrypt a message. A unique
        IV is generated per encryption call for security.
 
    RETURNS
       Object with encrypted ciphertext and IV, both as byte arrays. Iv is for generating a unique ciphertext
 */
async function encryptMessage(message) {
    if (!aesRoomKey) {
      throw new Error("aesRoomKey not set");
    }
    const enc = new TextEncoder();
    const iv = window.crypto.getRandomValues(new Uint8Array(12)); // AES-GCM IV
    const ciphertext = await window.crypto.subtle.encrypt(
      { name: 'AES-GCM', iv },
      aesRoomKey,
      enc.encode(message)
    );
    return {
      ciphertext: Array.from(new Uint8Array(ciphertext)),
      iv: Array.from(iv)
    };
}

/*
    NAME
        decryptMessage - Decrypts AES-GCM encrypted byte arrays.
 
    SYNOPSIS
        async function decryptMessage(ciphertextArr, ivArr)
            ciphertextArr --> Encrypted byte array.
            ivArr         --> Initialization Vector used during encryption.
 
    DESCRIPTION
        Decrypts AES-GCM encrypted data using shared `aesRoomKey`. Is async
 
    RETURNS
        Decoded UTF-8 string message.
 */
async function decryptMessage(ciphertextArr, ivArr) {
  if (!aesRoomKey) {
    throw new Error("aesRoomKey not set");
  }  
  const ciphertext = new Uint8Array(ciphertextArr);
    const iv = new Uint8Array(ivArr);
    const decrypted = await window.crypto.subtle.decrypt(
      { name: 'AES-GCM', iv },
      aesRoomKey,
      ciphertext
    );
    return new TextDecoder().decode(decrypted);
}

(async () => {
  await generateRSAKeypair();
  socket.emit('request-public-keys', { newUserSocketId: socket.id });
  console.log("requesting key");
  setTimeout(async () => {
    if (!aesRoomKey && knownPublicKeys.size === 0) {
      console.log("Likely first user in room — creating AES key");
      aesRoomKey = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
    }
  }, 1000);
})();

//END OF E2EE LOGIC



//only runs when someone enters a room with a messageform element, a room
if (messageForm != null) {
messageForm.addEventListener('submit', async e => {
  //stops page from refreshing and losing messages
  if (!roomName || !username) {
      console.warn("Missing roomName or username — not sending message.");
      return;
  }
  e.preventDefault()
  const message = messageInput.value;

  const tmessage = messageInput.value.trim();
  if (!message) {
    return;
  }
  
  //check for user commands
  if (message.startsWith('/')) {
    handleCommand(tmessage);
    //end method so command call isn't shown to chat
    return;
  }

  //this sends infro from client to server
  appendMessage(`You: ${message}`, true)
  messageSendCount++;
  console.log(message)
  //passes true for isOwnMessage
  if (!aesRoomKey) {
    console.log("aes room key is undefined");
  }
  const encrypted = await encryptMessage(message);
  socket.emit('send-chat-message',roomName,encrypted) //replace message with 'encrypted' once issue is resolved 
  //clears messageInput for future use
  messageInput.value = ''
})
}

//runs everytime a users opens the page
appendMessage("You Joined");
socket.emit('new-user',roomName, username)


socket.on('chat-message', async data => {
//socket.emit('chat-message','hello world')
//run received encrypted message through decryption before outputting it
//on the screen
console.log("Received: ", data);
try {
  const decrypted = await decryptMessage(data.ciphertext, data.iv);
  //passing false to indicate that this is a received message for coloring
  appendMessage(`${data.name}: ${decrypted}`, false)
} catch (e) {
  console.error("decryption failed: ", e);
}

})

//makes sure new users get AES key if they arrive after the room has been created
//*this will be all users except the room creator* 
socket.on('user-connected', async ({ name, socketId }) => {
  appendMessage(`${name} connected`);

  //ask new user for their public key
  socket.emit('request-public-keys', {newUserSocketId: socketId});

  //ask everyone else in room for their public key
  //socket.broadcast.emit('request-public-keys',{newUserSocketId: socketId})

  const MAXTRIES = 3;
  let tryCount = 0;

  const trySendAES = async () => {
    if (hasRoomKey && knownPublicKeys.has(socketId)) {
      console.log("Sending AES key to new user:", name, "socketId:", socketId);
      try {
        await createAndSendAESKey(socketId);
        return true; //success
      } catch (err) {
        console.warn("Initial AES key send failed to", socketId, err);
        return false; //for failure
      }
    } else {
      console.warn(`No AES key sent to ${socketId}: Missing key or public key`);
    }
  };

  // Retry loop with exponential backoff
  const retryLoop = async () => {
    const success = await trySendAES();
    if (success) return;

    if (tryCount < MAXTRIES) {
      tryCount++;
      const delay = 1000 * Math.pow(2, tryCount); // exponential backoff
      console.log(`Retry ${tryCount} in ${delay / 1000}s`);
      setTimeout(retryLoop, delay);
    } else {
      console.error(`Failed to send AES key to ${socketId} after ${MAXTRIES} attempts.`);
    }
  };

  retryLoop();

  (async () => {
    socket.emit('public-key', {
      room: roomName,
      name: username,
      key: await exportBase64Key(),
      fromSocketId: socket.id
    });
  })();
});

socket.on('user-disconnected',name => {
//socket.emit('chat-message','hello world')

  appendMessage(`${name} disconnected`)
  becomeHost();

})

/*
makes sure that the socket can tell if a user leaves a room by clicking the exit
link.
*/
if (exitLink) {
  exitLink.addEventListener('click', (e) => {
    e.preventDefault(); // stops page from refreshing
    socket.disconnect(); 

    // Add small delay to ensure server receives disconnect before navigating
    setTimeout(() => {
      window.location.href = "/";
    }, 100);
  });
}

/*
appendMessage() appendMessage()

NAME
    appendMessage - Displays a chat message on the room's message container.

SYNOPSIS
    function appendMessage(message, isOwnMessage = false, cssClass = '')
        message       --> The message string to display.
        isOwnMessage  --> Boolean indicating if the message was sent by the current user.
        cssClass      --> Optional CSS class to apply for special formatting.

DESCRIPTION
    This function constructs a timestamped chat message element and appends it to the 
    message container. Messages sent by the current user are styled with the 'sent' flag, 
    received messages with 'received', and system/command messages use a custom flag to color 
    them red for distinction.

RETURNS
    None. Modifies the chat by appending a new message div.
*/
function appendMessage(message,isOwnMessage= false, cssClass = '') {
  const messageElement = document.createElement('div')
  
  const now = new Date();
  const hours = now.getHours().toString().padStart(2, '0');
  const minutes = now.getMinutes().toString().padStart(2, '0');
  const timestamp = `[${hours}:${minutes}]`;
  
  messageElement.innerText = `${timestamp} ${message}`
  
  if (cssClass) {
    //for coloring command messages red to stand out
    messageElement.classList.add(cssClass);
  } else {
    //for coloring ones own messages grey like a text message
    messageElement.classList.add(isOwnMessage ? 'sent' : 'received');
  }
  
  messageContainer.append(messageElement)
}

/*
    NAME
        handleCommand - handles a variety of user commands in chat
 
    SYNOPSIS
        function handleCommand(input)
          input --> string parse with a '/' at the beginning to indicate a command
 
    DESCRIPTION
        handles each command with a switch statement, passes a 'command-output' member to append 
        message function to indicate a server output and color it red
 
    RETURNS
        nothing
    */
function handleCommand(input) {
  const args = input.slice(1).split(' ');
  const command = args.shift().toLowerCase();

  switch (command) {
    case 'help':
      appendMessage("SERVER: *Available commands:* /help /roll /users /clear", true, 'command-output');
      break;

    case 'roll':
      const roll = Math.floor(Math.random() * 6) + 1;
      appendMessage(`SERVER: ${username} rolled a ${roll}`,true, 'command-output');
      break;

    case 'users':
      socket.emit('request-user-list', roomName);
      break;

    case 'count':
      appendMessage(`SERVER: You have sent ${messageSendCount} message(s) since joining`,true,'command-output')
      break;

    case 'coin':
      const coin = Math.random() > 0.5 ? "HEADS" : "TAILS";
      appendMessage(`SERVER: ${username} flipped a coin: ${coin}`, true, 'command-output');
      break;
    
    case 'kick':
      if (args.length < 1) {
        appendMessage("Usage: /kick <username>", true, 'command-output');
      } else {
        socket.emit('kick-user', {
          room: roomName,
          target: args[0],
          issuer: username
        });
        becomeHost();
        appendMessage(`SERVER: ${args[0]} was kicked from the room`,true, 'command-output');
      }
      break;

    case 'clear':
      messageContainer.innerHTML = '';
      appendMessage("SERVER: cleared screen",true, 'command-output');
      break;

    default:
      appendMessage(`SERVER: Unknown command: /${command}`, true, 'command-output');
  }
}


/*
    NAME
        exportBase64Key - Exports current RSA public key in Base64.
 
    SYNOPSIS
        async function exportBase64Key()
 
    DESCRIPTION
        Converts RSA public key to SPKI format and base64 encodes it. Is a helper function.
 
    RETURNS
        Base64-encoded public key string.
 */
async function exportBase64Key() {
  const exported = await crypto.subtle.exportKey('spki', rsaKeyPair.publicKey);
  return btoa(String.fromCharCode(...new Uint8Array(exported)));
}

/*
    NAME
       becomeHost - Host fallback for client if it is the only room member.

    SYNOPSIS
       async function becomeHost()

    DESCRIPTION
       Re-checks user list to determine if this client is now host.
       If alone, triggers AES key regeneration for security and successful messaging.
       The actual key regeneration happens in request-user-list
*/
async function becomeHost() {
  socket.emit('request-user-list', roomName);
}