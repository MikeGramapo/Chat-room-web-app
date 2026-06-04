/*
    NAME
        index_script.js

    DESCRIPTION
        Client side logic for the index page, handles new room creation and keeping room list 
        up to date and live.
*/

//element variables
const roomContainer = document.getElementById('room-container')
const newRoomForm = document.getElementById('new-room-form');
const newRoomInput = document.getElementById('new-room-input');

const socket = io('http://localhost:3000')
console.log('index page');
console.log(window.username)

//prompt for inputting and creating new user rooms, done here instead of on html file
if (newRoomForm) {
  newRoomForm.addEventListener('submit', (e) => {
    e.preventDefault();
    const roomName = newRoomInput.value.trim();
    if (roomName) {
      socket.emit('create-room', roomName);
      //fake user to fix user count on index page
      socket.emit('new-user',roomName,window.username);

      newRoomInput.value = '';
      // Redirect after a slight delay
      setTimeout(() => {
        window.location.href = `/${roomName}`;
      }, 100);
    }
  });
}


//updates the element showing the available rooms and number of users inside
socket.on('update-room-list', (roomList) => {
    if (roomContainer != null) {
      const roomContainer = document.getElementById('room-container');
    roomContainer.innerHTML = ''; // Clear old
  
    roomList.forEach(room => {
      const roomElement = document.createElement('div');
      if (room.count == 0) {
        roomElement.innerText = `${room.name} (${1} user(s)`;
      } else {
        roomElement.innerText = `${room.name} (${room.count} user(s)`;
      }
      const roomLink = document.createElement('a');
      roomLink.href = `/${room.name}`;
      roomLink.innerText = 'Join';
  
      roomContainer.appendChild(roomElement);
      roomContainer.appendChild(roomLink);
    });
    }
    
});