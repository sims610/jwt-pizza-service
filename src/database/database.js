const mysql = require('mysql2/promise');
const bcrypt = require('bcrypt');
const config = require('../config.js');
const { StatusCodeError } = require('../endpointHelper.js');
const { Role } = require('../model/model.js');
const dbModel = require('./dbModel.js');
const logger = require('../logger.js');
class DB {
  constructor() {
    this.initialized = this.initializeDatabase();
  }

  async getMenu() {
    const connection = await this.getConnection();
    try {
      const rows = await this.query(connection, `SELECT * FROM menu`);
      return rows;
    } finally {
      connection.end();
    }
  }

  async addMenuItem(item) {
    const connection = await this.getConnection();
    try {
      const addResult = await this.query(connection, `INSERT INTO menu (title, description, image, price) VALUES (?, ?, ?, ?)`, [item.title, item.description, item.image, item.price]);
      return { ...item, id: addResult.insertId };
    } finally {
      connection.end();
    }
  }

  async addUser(user) {
    const connection = await this.getConnection();
    try {
      // Reject a duplicate email up front. The UNIQUE constraint on user.email is
      // the real guard (atomic, race-proof); this check just turns the common case
      // into a clean 409 instead of relying on the INSERT to fail.
      const existing = await this.query(connection, `SELECT id FROM user WHERE email=?`, [user.email]);
      if (existing.length > 0) {
        throw new StatusCodeError('email already in use', 409);
      }

      const hashedPassword = await bcrypt.hash(user.password, 10);

      let userResult;
      try {
        userResult = await this.query(connection, `INSERT INTO user (name, email, password) VALUES (?, ?, ?)`, [user.name, user.email, hashedPassword]);
      } catch (err) {
        // Two requests can pass the check above at once; the constraint still wins.
        if (err.code === 'ER_DUP_ENTRY' || err.errno === 1062) {
          throw new StatusCodeError('email already in use', 409);
        }
        throw err;
      }
      const userId = userResult.insertId;
      for (const role of user.roles) {
        switch (role.role) {
          case Role.Franchisee: {
            const franchiseId = await this.getID(connection, 'name', role.object, 'franchise');
            await this.query(connection, `INSERT INTO userRole (userId, role, objectId) VALUES (?, ?, ?)`, [userId, role.role, franchiseId]);
            break;
          }
          default: {
            await this.query(connection, `INSERT INTO userRole (userId, role, objectId) VALUES (?, ?, ?)`, [userId, role.role, 0]);
            break;
          }
        }
      }
      return { ...user, id: userId, password: undefined };
    } finally {
      connection.end();
    }
  }

  // Login check: the password is always required. A missing, empty or non-string
  // password fails the same way a wrong one does, so it can never skip the check.
  async getUser(email, password) {
    if (typeof email !== 'string' || typeof password !== 'string' || !email || !password) {
      throw new StatusCodeError('unknown user', 404);
    }
    const connection = await this.getConnection();
    try {
      const userResult = await this.query(connection, `SELECT * FROM user WHERE email=?`, [email]);
      const user = userResult[0];
      if (!user || !(await bcrypt.compare(password, user.password))) {
        throw new StatusCodeError('unknown user', 404);
      }
      return { ...user, roles: await this.getRoles(connection, user.id), password: undefined };
    } finally {
      connection.end();
    }
  }

  // Looks a user up by id with no password check. Only for callers that have
  // already authorized the request (for example, updateUser); never for login.
  async getUserById(userId) {
    const connection = await this.getConnection();
    try {
      const userResult = await this.query(connection, `SELECT * FROM user WHERE id=?`, [userId]);
      const user = userResult[0];
      if (!user) {
        throw new StatusCodeError('unknown user', 404);
      }
      return { ...user, roles: await this.getRoles(connection, user.id), password: undefined };
    } finally {
      connection.end();
    }
  }

  async getRoles(connection, userId) {
    const roleResult = await this.query(connection, `SELECT * FROM userRole WHERE userId=?`, [userId]);
    return roleResult.map((r) => ({ objectId: r.objectId || undefined, role: r.role }));
  }

  async updateUser(userId, name, email, password) {
    const connection = await this.getConnection();
    try {
      // Placeholders keep values out of the SQL text, so the password hash never
      // shows up in the DB logs (and user input can't inject SQL).
      const setClauses = [];
      const values = [];
      if (password) {
        setClauses.push('password=?');
        values.push(await bcrypt.hash(password, 10));
      }
      if (email) {
        setClauses.push('email=?');
        values.push(email);
      }
      if (name) {
        setClauses.push('name=?');
        values.push(name);
      }
      if (setClauses.length > 0) {
        await this.query(connection, `UPDATE user SET ${setClauses.join(', ')} WHERE id=?`, [...values, userId]);
      }
      return this.getUserById(userId);
    } finally {
      connection.end();
    }
  }

  async listUsers(page = 0, limit = 10, nameFilter = '*') {
    page = Math.max(0, parseInt(page) || 0);
    limit = Math.max(1, parseInt(limit) || 10);
    nameFilter = (nameFilter || '*').replace(/\*/g, '%');
    const offset = page * limit;

    const connection = await this.getConnection();
    try {
      let users = await this.query(connection, `SELECT id, name, email FROM user WHERE name LIKE ? ORDER BY id LIMIT ${limit + 1} OFFSET ${offset}`, [nameFilter]);

      const more = users.length > limit;
      if (more) {
        users = users.slice(0, limit);
      }

      for (const user of users) {
        const roleResult = await this.query(connection, `SELECT role, objectId FROM userRole WHERE userId=?`, [user.id]);
        user.roles = roleResult.map((r) => ({ objectId: r.objectId || undefined, role: r.role }));
      }
      return [users, more];
    } finally {
      connection.end();
    }
  }

  async deleteUser(userId) {
    const connection = await this.getConnection();
    try {
      await connection.beginTransaction();
      try {
        await this.query(connection, `DELETE FROM auth WHERE userId=?`, [userId]);
        await this.query(connection, `DELETE FROM userRole WHERE userId=?`, [userId]);
        await this.query(connection, `DELETE FROM user WHERE id=?`, [userId]);
        await connection.commit();
      } catch {
        await connection.rollback();
        throw new StatusCodeError('unable to delete user', 500);
      }
    } finally {
      connection.end();
    }
  }

  async loginUser(userId, token) {
    token = this.getTokenSignature(token);
    const connection = await this.getConnection();
    try {
      await this.query(connection, `INSERT INTO auth (token, userId) VALUES (?, ?) ON DUPLICATE KEY UPDATE token=token`, [token, userId]);
    } finally {
      connection.end();
    }
  }

  async isLoggedIn(token) {
    token = this.getTokenSignature(token);
    const connection = await this.getConnection();
    try {
      const authResult = await this.query(connection, `SELECT userId FROM auth WHERE token=?`, [token]);
      return authResult.length > 0;
    } finally {
      connection.end();
    }
  }

  async logoutUser(token) {
    token = this.getTokenSignature(token);
    const connection = await this.getConnection();
    try {
      await this.query(connection, `DELETE FROM auth WHERE token=?`, [token]);
    } finally {
      connection.end();
    }
  }

  async getOrders(user, page = 1) {
    const connection = await this.getConnection();
    try {
      const offset = this.getOffset(page, config.db.listPerPage);
      const orders = await this.query(connection, `SELECT id, franchiseId, storeId, date FROM dinerOrder WHERE dinerId=? LIMIT ${offset},${config.db.listPerPage}`, [user.id]);
      for (const order of orders) {
        let items = await this.query(connection, `SELECT id, menuId, description, price FROM orderItem WHERE orderId=?`, [order.id]);
        order.items = items;
      }
      return { dinerId: user.id, orders: orders, page };
    } finally {
      connection.end();
    }
  }

  async addDinerOrder(user, order) {
    if (!Array.isArray(order.items) || order.items.length === 0) {
      throw new StatusCodeError('an order must contain at least one item', 400);
    }
    const connection = await this.getConnection();
    try {
      // The store must exist AND belong to the given franchise. Without this a
      // client could attribute an order to any franchise/store it names (or a
      // nonexistent one), misreporting revenue and billing against a store that
      // never made the sale.
      const store = await this.query(connection, `SELECT id FROM store WHERE id=? AND franchiseId=?`, [order.storeId, order.franchiseId]);
      if (store.length === 0) {
        throw new StatusCodeError('invalid store for the given franchise', 400);
      }

      const orderResult = await this.query(connection, `INSERT INTO dinerOrder (dinerId, franchiseId, storeId, date) VALUES (?, ?, ?, now())`, [user.id, order.franchiseId, order.storeId]);
      const orderId = orderResult.insertId;
      // Price and description come from the menu table, never from the request,
      // so a client can't order a $0 pizza by sending its own price. The returned
      // items carry these trusted values too, since they are what gets sent on to
      // the factory.
      const items = [];
      for (const item of order.items) {
        const menuRows = await this.query(connection, `SELECT id, title, price FROM menu WHERE id=?`, [item.menuId]);
        if (menuRows.length === 0) {
          throw new StatusCodeError(`unknown menu item ${item.menuId}`, 400);
        }
        const menuItem = menuRows[0];
        await this.query(connection, `INSERT INTO orderItem (orderId, menuId, description, price) VALUES (?, ?, ?, ?)`, [orderId, menuItem.id, menuItem.title, menuItem.price]);
        items.push({ menuId: menuItem.id, description: menuItem.title, price: menuItem.price });
      }
      return { ...order, items, id: orderId };
    } finally {
      connection.end();
    }
  }

  async createFranchise(franchise) {
    const connection = await this.getConnection();
    try {
      for (const admin of franchise.admins) {
        const adminUser = await this.query(connection, `SELECT id, name FROM user WHERE email=?`, [admin.email]);
        if (adminUser.length == 0) {
          throw new StatusCodeError(`unknown user for franchise admin ${admin.email} provided`, 404);
        }
        admin.id = adminUser[0].id;
        admin.name = adminUser[0].name;
      }

      const franchiseResult = await this.query(connection, `INSERT INTO franchise (name) VALUES (?)`, [franchise.name]);
      franchise.id = franchiseResult.insertId;

      for (const admin of franchise.admins) {
        await this.query(connection, `INSERT INTO userRole (userId, role, objectId) VALUES (?, ?, ?)`, [admin.id, Role.Franchisee, franchise.id]);
      }

      return franchise;
    } finally {
      connection.end();
    }
  }

  async deleteFranchise(franchiseId) {
    const connection = await this.getConnection();
    try {
      await connection.beginTransaction();
      try {
        await this.query(connection, `DELETE FROM store WHERE franchiseId=?`, [franchiseId]);
        // Only franchisee roles point at a franchise. Admin and diner roles use
        // objectId 0, so without the role filter, deleting "franchise 0" wipes them.
        await this.query(connection, `DELETE FROM userRole WHERE objectId=? AND role=?`, [franchiseId, Role.Franchisee]);
        await this.query(connection, `DELETE FROM franchise WHERE id=?`, [franchiseId]);
        await connection.commit();
      } catch {
        await connection.rollback();
        throw new StatusCodeError('unable to delete franchise', 500);
      }
    } finally {
      connection.end();
    }
  }

  async getFranchises(authUser, page = 0, limit = 10, nameFilter = '*') {
    // Coerce paging to bounded integers before they reach the SQL. page/limit are
    // interpolated into the LIMIT/OFFSET text, so anything non-numeric here would
    // be SQL injection; the cap also stops a single request asking for every row.
    page = Math.max(0, parseInt(page) || 0);
    limit = Math.min(100, Math.max(1, parseInt(limit) || 10));
    nameFilter = (nameFilter || '*').replace(/\*/g, '%');

    const connection = await this.getConnection();
    const offset = page * limit;

    try {
      let franchises = await this.query(connection, `SELECT id, name FROM franchise WHERE name LIKE ? LIMIT ${limit + 1} OFFSET ${offset}`, [nameFilter]);

      const more = franchises.length > limit;
      if (more) {
        franchises = franchises.slice(0, limit);
      }

      for (const franchise of franchises) {
        if (authUser?.isRole(Role.Admin)) {
          await this.getFranchise(franchise);
        } else {
          franchise.stores = await this.query(connection, `SELECT id, name FROM store WHERE franchiseId=?`, [franchise.id]);
        }
      }
      return [franchises, more];
    } finally {
      connection.end();
    }
  }

  async getUserFranchises(userId) {
    const connection = await this.getConnection();
    try {
      let franchiseIds = await this.query(connection, `SELECT objectId FROM userRole WHERE role='franchisee' AND userId=?`, [userId]);
      if (franchiseIds.length === 0) {
        return [];
      }

      franchiseIds = franchiseIds.map((v) => v.objectId);
      const franchises = await this.query(connection, `SELECT id, name FROM franchise WHERE id in (${franchiseIds.join(',')})`);
      for (const franchise of franchises) {
        await this.getFranchise(franchise);
      }
      return franchises;
    } finally {
      connection.end();
    }
  }

  async getFranchise(franchise) {
    const connection = await this.getConnection();
    try {
      franchise.admins = await this.query(connection, `SELECT u.id, u.name, u.email FROM userRole AS ur JOIN user AS u ON u.id=ur.userId WHERE ur.objectId=? AND ur.role='franchisee'`, [franchise.id]);

      franchise.stores = await this.query(connection, `SELECT s.id, s.name, COALESCE(SUM(oi.price), 0) AS totalRevenue FROM dinerOrder AS do JOIN orderItem AS oi ON do.id=oi.orderId RIGHT JOIN store AS s ON s.id=do.storeId WHERE s.franchiseId=? GROUP BY s.id`, [franchise.id]);

      return franchise;
    } finally {
      connection.end();
    }
  }

  async createStore(franchiseId, store) {
    const connection = await this.getConnection();
    try {
      const insertResult = await this.query(connection, `INSERT INTO store (franchiseId, name) VALUES (?, ?)`, [franchiseId, store.name]);
      return { id: insertResult.insertId, franchiseId, name: store.name };
    } finally {
      connection.end();
    }
  }

  async deleteStore(franchiseId, storeId) {
    const connection = await this.getConnection();
    try {
      await this.query(connection, `DELETE FROM store WHERE franchiseId=? AND id=?`, [franchiseId, storeId]);
    } finally {
      connection.end();
    }
  }

  getOffset(currentPage = 1, listPerPage) {
    return (currentPage - 1) * [listPerPage];
  }

  getTokenSignature(token) {
    const parts = token.split('.');
    if (parts.length > 2) {
      return parts[2];
    }
    return '';
  }

  async query(connection, sql, params) {
    logger.dbLogger(sql);
    const [results] = await connection.execute(sql, params);
    return results;
  }

  async getID(connection, key, value, table) {
    const [rows] = await connection.execute(`SELECT id FROM ${table} WHERE ${key}=?`, [value]);
    if (rows.length > 0) {
      return rows[0].id;
    }
    throw new Error('No ID found');
  }

  async getConnection() {
    // Make sure the database is initialized before trying to get a connection.
    await this.initialized;
    return this._getConnection();
  }

  async _getConnection(setUse = true) {
    const connection = await mysql.createConnection({
      host: config.db.connection.host,
      user: config.db.connection.user,
      password: config.db.connection.password,
      connectTimeout: config.db.connection.connectTimeout,
      decimalNumbers: true,
    });
    if (setUse) {
      await connection.query(`USE ${config.db.connection.database}`);
    }
    return connection;
  }

  async initializeDatabase() {
    try {
      const connection = await this._getConnection(false);
      try {
        const dbExists = await this.checkDatabaseExists(connection);
        console.log(dbExists ? 'Database exists' : 'Database does not exist, creating it');

        await connection.query(`CREATE DATABASE IF NOT EXISTS ${config.db.connection.database}`);
        await connection.query(`USE ${config.db.connection.database}`);

        if (!dbExists) {
          console.log('Successfully created database');
        }

        for (const statement of dbModel.tableCreateStatements) {
          await connection.query(statement);
        }

        // CREATE TABLE IF NOT EXISTS won't add UNIQUE(email) to a table that
        // already exists, so bring older databases up to the current schema.
        await this.ensureEmailUnique(connection);

        if (!dbExists) {
          const defaultAdmin = { name: '常用名字', email: 'a@jwt.com', password: 'admin', roles: [{ role: Role.Admin }] };
          this.addUser(defaultAdmin);
        }
      } finally {
        connection.end();
      }
    } catch (err) {
      console.error(JSON.stringify({ message: 'Error initializing database', exception: err.message, connection: config.db.connection }));
    }
  }

  // Idempotently ensures user.email has a UNIQUE index. Safe to run on every
  // startup: it no-ops once the index exists, and if the table still holds
  // duplicate emails (so the index can't be added) it logs what to do rather
  // than deleting anyone's data.
  async ensureEmailUnique(connection) {
    const [idx] = await connection.query(
      `SELECT 1 FROM information_schema.STATISTICS
       WHERE table_schema=? AND table_name='user' AND column_name='email' AND non_unique=0 LIMIT 1`,
      [config.db.connection.database]
    );
    if (idx.length > 0) {
      return;
    }
    try {
      await connection.query(`ALTER TABLE user ADD UNIQUE (email)`);
      console.log('Added UNIQUE constraint on user.email');
    } catch (err) {
      if (err.code === 'ER_DUP_ENTRY' || err.errno === 1062) {
        console.error('Cannot add UNIQUE(user.email): duplicate emails exist. Dedupe them (keep one row per email, remove the rest and their auth/userRole rows), then restart.');
      } else {
        throw err;
      }
    }
  }

  async checkDatabaseExists(connection) {
    const [rows] = await connection.execute(`SELECT SCHEMA_NAME FROM INFORMATION_SCHEMA.SCHEMATA WHERE SCHEMA_NAME = ?`, [config.db.connection.database]);
    return rows.length > 0;
  }
}

const db = new DB();
module.exports = { Role, DB: db };
