/*
    NAME
        db.js — Provides MySQL database connection and user-related query functions.

*/

require('dotenv').config();
const mysql = require('mysql2');

const pool = mysql.createPool({
    host: process.env.MYSQL_HOST || 'localhost',
    user: process.env.MYSQL_USER || 'root',
    password: process.env.MYSQL_PASSWORD || '',
    database: process.env.MYSQL_DATABASE || 'users'
}).promise();


/*

     NAME
        getRows — Fetches all users from user_list.

    SYNOPSIS
         async function getRows()

    DESCRIPTION
         Executes a SELECT * FROM user_list query.
        Returns all users from the table.
 
    RETURNS
          An array of user row objects.
 */
async function getRows() {
    const [rows] = await pool.query('SELECT * FROM user_list;');
    return rows;
}

/*
  NAME
      getSingleRow — Fetches one user by their ID.
 
  SYNOPSIS
      async function getSingleRow(id)
          id    --> ID of the user to retrieve.
 
  DESCRIPTION
      Queries the user_list table by ID. If user not found, throws error.
 
  RETURNS
      A single user row object.
*/
async function getSingleRow(id) {
    const [rows] = await pool.query('SELECT * FROM user_list WHERE id = ?', [id]);
    if (rows.length === 0) {
        throw new Error(`User with ID ${id} not found.`);
    }
    return rows[0];
}
/* 
  NAME
      createUser — Adds a new user to the database.
 
  SYNOPSIS
      async function createUser(username, password)
          username --> New user’s chosen username
          password --> Hashed password to store
 
  DESCRIPTION
      Performs an INSERT into user_list with username and password hash.
 
  RETURNS
      Nothing. If insert fails, throws DB error.
 */
async function createUser(username, password) {
    await pool.query(
        'INSERT INTO user_list(username, passwrd_hash) VALUES (?, ?)',
        [username, password]
    );
}

module.exports = {
    pool,
    getRows,
    getSingleRow,
    createUser
};
