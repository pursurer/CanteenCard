-- CanteenCard schema + seed. Loaded by postgres on first start
-- (docker-entrypoint-initdb.d). Runs only when the data volume is empty.

DROP TABLE IF EXISTS transactions, users CASCADE;

-- Passwords: the old seed had plain MD5 hashes (fast, no salt: a laptop guesses
-- them in seconds). We cannot read the passwords back, so each old MD5 hash is
-- hashed again with scrypt (salted and slow) and marked 'md5$'. At the next good
-- login, web/app.py stores a normal scrypt hash of the password instead.

CREATE TABLE users (
    id       SERIAL PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    role     TEXT NOT NULL,                 -- 'student' | 'cashier' | 'admin'
    balance  NUMERIC(8,2) NOT NULL DEFAULT 0
);

CREATE TABLE transactions (
    id         SERIAL PRIMARY KEY,
    kind       TEXT NOT NULL,               -- 'transfer' | 'topup'
    from_id    INTEGER REFERENCES users(id) ON DELETE CASCADE,
    to_id      INTEGER REFERENCES users(id) ON DELETE CASCADE,
    amount     NUMERIC(8,2) NOT NULL,
    message    TEXT,
    created_at TIMESTAMP NOT NULL DEFAULT now()
);

-- admin (id 1), cashiers (ids 2..3)
-- The old admin password is in the Git history (.env, commit 4b89c81), so it
-- was changed. The new one is not in this repository.
INSERT INTO users (username,password,role,balance) VALUES ('admin','scrypt:32768:8:1$iobFUjeHEHW4SknO$971daf082f85ac817ceba41d18c00a39532942f5d64bd5d0e93975e483d4c0c8e971170cde4a710451f70ce2a7d37f7ad24a1d2b7a5c82b5c4c7421ca90f9378','admin',0);
INSERT INTO users (username,password,role,balance) VALUES ('cashier.wu','md5$scrypt:32768:8:1$St4WV14h3bqev5hX$d0211f822fc666787d7c27955025f49331ef045a7e1eda71688bf83c16916f1fc11c2505a9fac7d2bdbc2c17dfc22ddef795cef987a9729719ec8830092fda8f','cashier',0);
INSERT INTO users (username,password,role,balance) VALUES ('cashier.diaz','md5$scrypt:32768:8:1$Oe2C4Q0iqFaoUrQZ$dca993497b2ec6f629e5a168d28d2e162c11da1afa2abeb0b4e864729818a9da8b9822184965c9418cd8660ada25b89bab0ea695852dbaf76f43a864c0dbb50b','cashier',0);

-- students (ids 4..15)
INSERT INTO users (username,password,role,balance) VALUES ('alice','md5$scrypt:32768:8:1$hp7pK9TOP8YH1z0J$f5db2fa97450c47a45d7d7598e4b9be86c347bcefe8cebdff4c9870c83189af74c42613198212b753c56b3c57fd5fc1dce0b91fcf62f060047b9d70f00c2fb03','student',20.00);
INSERT INTO users (username,password,role,balance) VALUES ('bob','md5$scrypt:32768:8:1$80VkHdKHfo3BoRA0$10741a378f2fceea3cea15e03834c956f76125ee526b9c53bf46c35df0789d9927b847e636276520812750218e981c5893d1eed83d0d59f8b967d4e25d4ce3af','student',12.50);
INSERT INTO users (username,password,role,balance) VALUES ('carol','md5$scrypt:32768:8:1$VVISo3qTy6tQfBpk$2aef6e22d95e72182c844dc84b23bc14452e33ae054a935ed463a405792c28cd3299416f31927bf33ce0c3fbd87ab8d84c14edcd1bb2cc01d06a44f7b3a04dad','student',31.00);
INSERT INTO users (username,password,role,balance) VALUES ('dave','md5$scrypt:32768:8:1$za5woauw0RpBUg5q$ae14a6ce3c65798635f6cd6c38189c331ed282967f9e5e58eed75064ec075ba6de0e8f7f69b280f1e06e60bda6b3d06be5f4a5661bf53260380656c4287cc19e','student',8.20);
INSERT INTO users (username,password,role,balance) VALUES ('eve','md5$scrypt:32768:8:1$5jJ5N38hnTYHaiw2$7e7d9160ec25e037480cab18eb2f84afd3d4dc5d4acfa127591286a726072716c7a77d9fd80a4fc9104895bded65f493ea2401b429763f81903b70f7ce784112','student',45.00);
INSERT INTO users (username,password,role,balance) VALUES ('frank','md5$scrypt:32768:8:1$Tar6KPfh0DoL4ClH$5f9e4c23411d1bf1c70287fb11c966cbb36c7aab4894bb110be45761961a38a33a3b0e35790e61e0b0b9c742c0527d27c0ddcc0f8c3bcecd7629fcad28e661ce','student',3.80);
INSERT INTO users (username,password,role,balance) VALUES ('grace','md5$scrypt:32768:8:1$tCJrNh8nVM7vGfjT$7485cdbc1d7f3d74c24f3dd98ebf629574682fd5db4e87db239b3a7a28e43ba796d71e0d5d71b87ab256ac1b4d8a539f41f695259745064e88f57cc8c2b9a761','student',17.40);
INSERT INTO users (username,password,role,balance) VALUES ('heidi','md5$scrypt:32768:8:1$8oc3987uPLg1y7EO$3fc099df42a17178adfd9a1c2039a6540f469049003c8b2ecd1de7b7bb3afdfbd51b1e06c2e9501e6fd5971fa16547c5c9dad4467642b1a9bb156ad9be322499','student',22.00);
INSERT INTO users (username,password,role,balance) VALUES ('ivan','md5$scrypt:32768:8:1$puL9FrUcpHpEmqw3$3203889039e68a00b9b4274f89e7962334b6dacae344817b9270dcc317229a2717ca0ca16bed7d40f2d306313a0665375164d7893a79207148f4b150f2ed1010','student',9.90);
INSERT INTO users (username,password,role,balance) VALUES ('judy','md5$scrypt:32768:8:1$SzcOzz3Ku47MqFJt$613bb3b97cac69bc9cbe61cab251c917c10ee18426eddda3978f8e8f60599046ca488506c2cbf753ec1b91da313896b7c028282e614e641f0833f86d5fd0a2bf','student',60.00);
INSERT INTO users (username,password,role,balance) VALUES ('mallory','md5$scrypt:32768:8:1$a8tZc6lfxfqCV1Hr$90fb7c3801a431e40d5e8e8c3d24fa9d4cc121b9aff02ddf9981887ea8a45a6c723b19b72260d7403aef9951dc09f6e5b372d180a5bc115857904507b55d07b1','student',14.30);
INSERT INTO users (username,password,role,balance) VALUES ('niaj','md5$scrypt:32768:8:1$oVL0dbLqDgw1BbCE$9d65996a176f5616c5104b62e40fb4afca94e4c29d87a81d39ed9b8387171ed04b5d84c09c0772d6b26b85177ce58513b9f0451095bcced900eaa2d49e05841f','student',27.75);

-- transactions (ids 1..25)
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('transfer',5,6,4.50,'Thanks for lunch!',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '1 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('topup',2,7,20.00,'Top-up at the desk',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '2 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('transfer',4,5,3.00,'Coffee',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '3 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('topup',3,8,15.00,'Top-up at the desk',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '4 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('transfer',9,10,6.20,'Pizza share',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '5 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('transfer',11,12,2.50,'Bubble tea',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '6 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('topup',2,13,30.00,'Top-up at the desk',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '7 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('transfer',14,15,5.00,'Sorry I was late',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '8 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('transfer',6,4,7.50,'Noodles on Tuesday',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '9 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('transfer',7,8,1.80,'Vending machine',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '10 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('topup',3,5,10.00,'Top-up at the desk',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '11 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('transfer',10,11,9.00,'Birthday cake, my part',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '12 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('transfer',12,13,4.00,'Dumplings',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '13 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('topup',2,9,5.00,'Top-up at the desk',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '14 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('transfer',13,14,12.00,'Group dinner',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '15 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('transfer',15,6,3.30,'Sandwich',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '16 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('topup',3,10,25.00,'Top-up at the desk',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '17 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('transfer',8,9,2.00,'You forgot your card again',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '18 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('transfer',5,7,6.50,'Hot pot',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '19 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('topup',2,15,20.00,'Top-up at the desk',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '20 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('transfer',11,5,1.50,'Tea',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '21 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('transfer',6,10,8.00,'Salad and dessert',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '22 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('topup',3,12,10.00,'Top-up at the desk',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '23 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('transfer',14,13,4.20,'Thanks for yesterday',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '24 days');
INSERT INTO transactions (kind,from_id,to_id,amount,message,created_at) VALUES ('transfer',9,11,3.00,'Breakfast',TIMESTAMP '2026-11-02 12:00:00' + INTERVAL '25 days');
