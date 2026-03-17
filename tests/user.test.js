

const test = require('node:test');
const assert = require('node:assert');
const request = require('supertest');
const mongoose = require('mongoose');
const app = require('../src/app');
const User = require('../src/models/user.model');

test('User Registration', async (t) => {
  // Connect to a test database
  t.before(async () => {
    await mongoose.connect('mongodb://root:example@localhost:27017/auth-system-test?authSource=admin');
  });

  // Clear the database after each test
  t.afterEach(async () => {
    await User.deleteMany({});
  });

  // Disconnect after all tests
  t.after(async () => {
    await mongoose.connection.dropDatabase();
    await mongoose.connection.close();
  });
  await t.test('should register a new user successfully', async () => {
    const res = await request(app)
      .post('/api/users/register')
      .send({
        name: 'Test User',
        email: 'test@example.com',
        password: 'password123',
      });

    assert.strictEqual(res.statusCode, 201);
    assert.ok(res.body._id);
    assert.strictEqual(res.body.name, 'Test User');
    assert.strictEqual(res.body.email, 'test@example.com');
    assert.ok(res.body.message.includes('check your email'));

    // Verify cookies are NOT set on registration anymore
    const cookies = res.headers['set-cookie'];
    assert.ok(!cookies || !cookies.some(c => c.startsWith('jwt=')), 'Should NOT set a jwt cookie on register');
    
    // Verify user is in DB and has verification token
    const userInDb = await User.findOne({ email: 'test@example.com' });
    assert.ok(userInDb);
    assert.strictEqual(userInDb.isVerified, false);
    assert.ok(userInDb.verificationToken);
    assert.ok(userInDb.verificationTokenExpire);
  });

  await t.test('should not register user with duplicate email', async () => {
    // Create base user
    await User.create({
      name: 'Existing User',
      email: 'test@example.com',
      password: 'password123',
    });

    const res = await request(app)
      .post('/api/users/register')
      .send({
        name: 'Another User',
        email: 'test@example.com',
        password: 'password456',
      });

    assert.strictEqual(res.statusCode, 400);
    assert.strictEqual(res.body.message, 'User already exists');
  });

  await t.test('should fail if missing required fields', async () => {
    const res = await request(app)
      .post('/api/users/register')
      .send({
        email: 'test@example.com',
        // missing name and password
      });

    assert.strictEqual(res.statusCode, 400); // Wait, mongoose validation errors often return 500 in the generic error handler right now. Let's send a 400 explicitly for validation.
  });
});

test('User Login', async (t) => {
  t.before(async () => {
    await mongoose.connect('mongodb://root:example@localhost:27017/auth-system-test?authSource=admin');
  });

  t.afterEach(async () => {
    await User.deleteMany({});
  });

  t.after(async () => {
    await mongoose.connection.dropDatabase();
    await mongoose.connection.close();
  });

  await t.test('should login user successfully', async () => {
    // Register base user
    await User.create({
      name: 'Test User',
      email: 'test@example.com',
      password: 'password123',
      isVerified: true,
    });

    const res = await request(app)
      .post('/api/users/login')
      .send({
        email: 'test@example.com',
        password: 'password123',
      });

    assert.strictEqual(res.statusCode, 200);
    assert.strictEqual(res.body.email, 'test@example.com');
    assert.ok(!res.body.token, 'Token should not be in the response body');
    
    const cookies = res.headers['set-cookie'];
    assert.ok(cookies, 'Should set a cookie');
    const jwtCookie = cookies.find(c => c.startsWith('jwt='));
    assert.ok(jwtCookie, 'Should set a jwt cookie');

    const token = jwtCookie.split(';')[0].split('=')[1];
    const jwt = require('jsonwebtoken');
    const decoded = jwt.decode(token);
    assert.strictEqual(decoded.userId.toString(), res.body._id.toString());
    assert.ok(decoded.exp);
  });

  await t.test('should fail login if not verified', async () => {
    // Register base user without verifying
    await User.create({
      name: 'Unverified User',
      email: 'unverified@example.com',
      password: 'password123',
      isVerified: false,
    });

    const res = await request(app)
      .post('/api/users/login')
      .send({
        email: 'unverified@example.com',
        password: 'password123',
      });

    assert.strictEqual(res.statusCode, 401);
    assert.strictEqual(res.body.message, 'Please verify your email');
  });

  await t.test('should fail if email is not found', async () => {
    const res = await request(app)
      .post('/api/users/login')
      .send({
        email: 'nonexistent@example.com',
        password: 'password123',
      });

    assert.strictEqual(res.statusCode, 401);
    assert.strictEqual(res.body.message, 'Invalid email or password');
  });

  await t.test('should fail with incorrect password', async () => {
    await User.create({
      name: 'Test User',
      email: 'test@example.com',
      password: 'password123',
      isVerified: true,
    });

    const res = await request(app)
      .post('/api/users/login')
      .send({
        email: 'test@example.com',
        password: 'wrongpassword',
      });

    assert.strictEqual(res.statusCode, 401);
    assert.strictEqual(res.body.message, 'Invalid email or password');
  });
});

test('Protected Routes', async (t) => {
  t.before(async () => {
    await mongoose.connect('mongodb://root:example@localhost:27017/auth-system-test?authSource=admin');
  });

  t.afterEach(async () => {
    await User.deleteMany({});
  });

  t.after(async () => {
    await mongoose.connection.dropDatabase();
    await mongoose.connection.close();
  });

  await t.test('should fail to access profile without token', async () => {
    const res = await request(app).get('/api/users/profile');

    assert.strictEqual(res.statusCode, 401);
    assert.strictEqual(res.body.message, 'Not authorized, no token');
  });

  await t.test('should access profile successfully with valid token', async () => {
    // Create verified base user
    await User.create({
      name: 'Test Profile User',
      email: 'profile@example.com',
      password: 'password123',
      isVerified: true,
    });

    const loginRes = await request(app)
      .post('/api/users/login')
      .send({
        email: 'profile@example.com',
        password: 'password123',
      });

    const cookies = loginRes.headers['set-cookie'];
    const jwtCookie = cookies.find(c => c.startsWith('jwt='));
    const token = jwtCookie.split(';')[0]; // Gets "jwt=...."

    const res = await request(app)
      .get('/api/users/profile')
      .set('Cookie', token);

    assert.strictEqual(res.statusCode, 200);
    assert.strictEqual(res.body.message, 'Profile retrieved successfully');
    assert.strictEqual(res.body.user.email, 'profile@example.com');
  });

  await t.test('should fail to access profile with invalid token', async () => {
    const res = await request(app)
      .get('/api/users/profile')
      .set('Cookie', 'jwt=faketoken123');

    assert.strictEqual(res.statusCode, 401);
    assert.strictEqual(res.body.message, 'Not authorized, token failed'); // Our middleware falls back to this for jwt.verify errors
  });
});

test('Refresh Token', async (t) => {
  t.before(async () => {
    await mongoose.connect('mongodb://root:example@localhost:27017/auth-system-test?authSource=admin');
  });

  t.afterEach(async () => {
    await User.deleteMany({});
  });

  t.after(async () => {
    await mongoose.connection.dropDatabase();
    await mongoose.connection.close();
  });

  await t.test('should refresh access token logically', async () => {
    // 1. Create Verified User
    await User.create({
      name: 'Refresh Test User',
      email: 'refresh@example.com',
      password: 'password123',
      isVerified: true,
    });

    const loginRes = await request(app)
      .post('/api/users/login')
      .send({
        email: 'refresh@example.com',
        password: 'password123',
      });

    const cookies = loginRes.headers['set-cookie'];
    const refreshTokenCookie = cookies.find(c => c.startsWith('refreshToken='));
    const refreshToken = refreshTokenCookie.split(';')[0]; // "refreshToken=...."

    // 2. Refresh the token
    const refreshRes = await request(app)
      .post('/api/users/refresh')
      .set('Cookie', refreshToken);

    assert.strictEqual(refreshRes.statusCode, 200);
    assert.strictEqual(refreshRes.body.message, 'Token refreshed successfully');

    // Asserts new cookies are set
    const newCookies = refreshRes.headers['set-cookie'];
    assert.ok(newCookies);
    assert.ok(newCookies.find(c => c.startsWith('jwt=')));
    assert.ok(newCookies.find(c => c.startsWith('refreshToken=')));
  });

  await t.test('should fail to refresh with invalid token', async () => {
    const refreshRes = await request(app)
      .post('/api/users/refresh')
      .set('Cookie', 'refreshToken=abc123invalid');

    assert.strictEqual(refreshRes.statusCode, 403);
    assert.strictEqual(refreshRes.body.message, 'Refresh token is invalid or expired');
  });

  await t.test('should fail to refresh with no token', async () => {
    const refreshRes = await request(app).post('/api/users/refresh');

    assert.strictEqual(refreshRes.statusCode, 401);
    assert.strictEqual(refreshRes.body.message, 'Not authorized, no refresh token');
  });
});

test('User Logout', async (t) => {
  t.before(async () => {
    await mongoose.connect('mongodb://root:example@localhost:27017/auth-system-test?authSource=admin');
  });

  t.afterEach(async () => {
    await User.deleteMany({});
  });

  t.after(async () => {
    await mongoose.connection.dropDatabase();
    await mongoose.connection.close();
  });

  await t.test('should logout user and clear cookies', async () => {
    // 1. Create Verified User
    await User.create({
      name: 'Logout Test User',
      email: 'logoutt@example.com',
      password: 'password123',
      isVerified: true,
    });

    const loginRes = await request(app)
      .post('/api/users/login')
      .send({
        email: 'logoutt@example.com',
        password: 'password123',
      });

    const cookies = loginRes.headers['set-cookie'];
    const refreshTokenCookie = cookies.find(c => c.startsWith('refreshToken='));
    const refreshToken = refreshTokenCookie.split(';')[0];

    // Logout
    const logoutRes = await request(app)
      .post('/api/users/logout')
      .set('Cookie', refreshToken);

    assert.strictEqual(logoutRes.statusCode, 200);
    assert.strictEqual(logoutRes.body.message, 'User logged out successfully');

    // Check cookies cleared
    const clearCookies = logoutRes.headers['set-cookie'];
    assert.ok(clearCookies);
    assert.ok(clearCookies.some(c => c.startsWith('jwt=;') || c.startsWith('jwt= ;') || c.includes('jwt=;')));
    assert.ok(clearCookies.some(c => c.startsWith('refreshToken=;') || c.startsWith('refreshToken= ;') || c.includes('refreshToken=;')));

    // Should fail to access protected route
    const profileRes = await request(app)
      .get('/api/users/profile'); // no cookie provided since they are cleared
    assert.strictEqual(profileRes.statusCode, 401);

    // Should fail to refresh token
    const refreshRes = await request(app)
      .post('/api/users/refresh')
      .set('Cookie', refreshToken); // sending old refresh token

    assert.strictEqual(refreshRes.statusCode, 403);
    assert.strictEqual(refreshRes.body.message, 'Refresh token is invalid or expired');
  });

  await t.test('should return success even if no token provided', async () => {
    const logoutRes = await request(app).post('/api/users/logout');
    assert.strictEqual(logoutRes.statusCode, 200);
    assert.strictEqual(logoutRes.body.message, 'User logged out successfully');
  });
});

test('Email Verification', async (t) => {
  t.before(async () => {
    await mongoose.connect('mongodb://root:example@localhost:27017/auth-system-test?authSource=admin');
  });

  t.afterEach(async () => {
    await User.deleteMany({});
  });

  t.after(async () => {
    await mongoose.connection.dropDatabase();
    await mongoose.connection.close();
  });

  await t.test('should verify email successfully with valid token', async () => {
    const unhashedToken = 'mysecrettoken123';
    const hashedToken = require('crypto').createHash('sha256').update(unhashedToken).digest('hex');
    
    const user = await User.create({
      name: 'Verify User',
      email: 'verify@example.com',
      password: 'password123',
      verificationToken: hashedToken,
      verificationTokenExpire: Date.now() + 10 * 60 * 1000 // 10 minutes
    });

    const res = await request(app).get(`/api/users/verify-email?token=${unhashedToken}`);
    
    assert.strictEqual(res.statusCode, 200);
    assert.strictEqual(res.body.message, 'Email verified successfully');

    // Make sure user correctly updated
    const verifiedUser = await User.findById(user._id);
    assert.strictEqual(verifiedUser.isVerified, true);
    assert.strictEqual(verifiedUser.verificationToken, undefined);
    assert.strictEqual(verifiedUser.verificationTokenExpire, undefined);
  });

  await t.test('should fail to verify email with invalid token', async () => {
    const res = await request(app).get(`/api/users/verify-email?token=invalidtoken`);
    
    assert.strictEqual(res.statusCode, 400);
    assert.strictEqual(res.body.message, 'Invalid or expired verification token');
  });

  await t.test('should fail to verify email with missing token', async () => {
    const res = await request(app).get(`/api/users/verify-email`);
    
    assert.strictEqual(res.statusCode, 400);
    assert.strictEqual(res.body.message, 'Invalid or missing token');
  });

  await t.test('should fail to verify email with expired token', async () => {
    const unhashedToken = 'expiredtoken123';
    const hashedToken = require('crypto').createHash('sha256').update(unhashedToken).digest('hex');
    
    await User.create({
      name: 'Expired User',
      email: 'expired@example.com',
      password: 'password123',
      verificationToken: hashedToken,
      verificationTokenExpire: Date.now() - 1000 // Expired 1 second ago
    });

    const res = await request(app).get(`/api/users/verify-email?token=${unhashedToken}`);
    
    assert.strictEqual(res.statusCode, 400);
    assert.strictEqual(res.body.message, 'Invalid or expired verification token');
  });
});

test('Password Reset Flow', async (t) => {
  t.before(async () => {
    await mongoose.connect('mongodb://root:example@localhost:27017/auth-system-test?authSource=admin');
  });

  t.afterEach(async () => {
    await User.deleteMany({});
  });

  t.after(async () => {
    await mongoose.connection.dropDatabase();
    await mongoose.connection.close();
  });

  await t.test('should successfully request password reset with valid email', async () => {
    await User.create({
      name: 'Reset Base User',
      email: 'resetbase@example.com',
      password: 'oldpassword123',
      isVerified: true
    });

    const res = await request(app)
      .post('/api/users/forgot-password')
      .send({ email: 'resetbase@example.com' });

    assert.strictEqual(res.statusCode, 200);
    assert.strictEqual(res.body.message, 'If that email is registered, you will receive a reset link.');

    // Verify token was actually stored in DB
    const user = await User.findOne({ email: 'resetbase@example.com' });
    assert.ok(user.resetPasswordToken);
    assert.ok(user.resetPasswordExpire);
  });

  await t.test('should return safe success message on invalid email', async () => {
    const res = await request(app)
      .post('/api/users/forgot-password')
      .send({ email: 'doesnotexist@example.com' });

    assert.strictEqual(res.statusCode, 200);
    assert.strictEqual(res.body.message, 'If that email is registered, you will receive a reset link.');
  });

  await t.test('should reset password successfully and invalidate session', async () => {
    // Stage 1: Put user inside reset state
    const unhashedToken = 'secretresettoken';
    const hashedToken = require('crypto').createHash('sha256').update(unhashedToken).digest('hex');

    const user = await User.create({
      name: 'Reset Process User',
      email: 'resetproc@example.com',
      password: 'oldpassword123',
      isVerified: true,
      resetPasswordToken: hashedToken,
      resetPasswordExpire: Date.now() + 10 * 60 * 1000,
      refreshToken: 'some_active_session_token'
    });

    // Stage 2: Perform reset
    const res = await request(app)
      .post(`/api/users/reset-password?token=${unhashedToken}`)
      .send({ password: 'newpassword123!' });

    assert.strictEqual(res.statusCode, 200);
    assert.strictEqual(res.body.message, 'Password reset successful. Please login with your new password.');

    // Verify it updated in DB + token logic cleared
    const updatedUser = await User.findById(user._id);
    assert.strictEqual(updatedUser.resetPasswordToken, undefined);
    assert.strictEqual(updatedUser.resetPasswordExpire, undefined);
    assert.strictEqual(updatedUser.refreshToken, ''); // Invalidated session

    // Verify Old Password Rejected
    const oldLogin = await request(app)
      .post('/api/users/login')
      .send({ email: 'resetproc@example.com', password: 'oldpassword123' });
    assert.strictEqual(oldLogin.statusCode, 401);

    // Verify New Password Successful
    const newLogin = await request(app)
      .post('/api/users/login')
      .send({ email: 'resetproc@example.com', password: 'newpassword123!' });
    assert.strictEqual(newLogin.statusCode, 200);
  });

  await t.test('should fail to reset on expired token', async () => {
    const unhashedToken = 'expiredreset';
    const hashedToken = require('crypto').createHash('sha256').update(unhashedToken).digest('hex');

    await User.create({
      name: 'Expired Reset User',
      email: 'expiredreset@example.com',
      password: 'password123',
      isVerified: true,
      resetPasswordToken: hashedToken,
      resetPasswordExpire: Date.now() - 1000 // 1 sec ago
    });

    const res = await request(app)
      .post(`/api/users/reset-password?token=${unhashedToken}`)
      .send({ password: 'newpassword123!' });

    assert.strictEqual(res.statusCode, 400);
    assert.strictEqual(res.body.message, 'Invalid or expired reset token');
  });
});
