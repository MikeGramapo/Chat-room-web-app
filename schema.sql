create database if not exists users;
use users;

create table user_list (
    id int auto_Increment Primary key,
    username varchar(50) not null unique,
    passwrd_hash varchar(500) not null
);

insert into user_list (username, passwrd_hash) 
values ('johnny', '234234523412345234');

use users;

CREATE TABLE messages (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    encrypted_message TEXT NOT NULL,
    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES user_list(id)
);