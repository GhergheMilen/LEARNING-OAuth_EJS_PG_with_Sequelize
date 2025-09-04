create TABLE users(
    id serial primary key,
    email varchar(45) not null unique,
    password varchar(60),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_login TIMESTAMP,
    google_id varchar(30)
);
create table secrets(
    id serial primary key,
    users_id int not null,
    secret varchar(150),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    foreign key (users_id) references users(id) ON DELETE CASCADE
);
select *
from users;
SELECT *
FROM secrets drop table users;
DROP table secrets;
delete from users
where id = 1
alter table users
add column googleId varchar(30)