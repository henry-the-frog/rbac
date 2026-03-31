// rbac.js — Role-Based Access Control

export class RBAC {
  constructor() {
    this._roles = new Map(); // role → Set<permission>
    this._users = new Map(); // userId → Set<role>
    this._hierarchy = new Map(); // role → Set<parentRole>
    this._resources = new Map(); // resource → Map<action, Set<role>>
  }

  // Role management
  addRole(role, permissions = []) {
    if (!this._roles.has(role)) this._roles.set(role, new Set());
    for (const perm of permissions) this._roles.get(role).add(perm);
    return this;
  }

  addPermission(role, permission) {
    if (!this._roles.has(role)) this.addRole(role);
    this._roles.get(role).add(permission);
    return this;
  }

  removePermission(role, permission) {
    this._roles.get(role)?.delete(permission);
    return this;
  }

  // Role hierarchy
  inherit(childRole, parentRole) {
    if (!this._hierarchy.has(childRole)) this._hierarchy.set(childRole, new Set());
    this._hierarchy.get(childRole).add(parentRole);
    return this;
  }

  // Get all permissions for a role (including inherited)
  getRolePermissions(role) {
    const perms = new Set(this._roles.get(role) || []);
    const parents = this._hierarchy.get(role);
    if (parents) {
      for (const parent of parents) {
        for (const perm of this.getRolePermissions(parent)) perms.add(perm);
      }
    }
    return perms;
  }

  // User management
  assignRole(userId, role) {
    if (!this._users.has(userId)) this._users.set(userId, new Set());
    this._users.get(userId).add(role);
    return this;
  }

  removeRole(userId, role) {
    this._users.get(userId)?.delete(role);
    return this;
  }

  getUserRoles(userId) { return [...(this._users.get(userId) || [])]; }

  // Get all permissions for a user
  getUserPermissions(userId) {
    const perms = new Set();
    for (const role of (this._users.get(userId) || [])) {
      for (const perm of this.getRolePermissions(role)) perms.add(perm);
    }
    return perms;
  }

  // Check permission
  can(userId, permission) { return this.getUserPermissions(userId).has(permission); }

  // Resource-based access control
  grant(role, resource, action) {
    const key = `${resource}:${action}`;
    this.addPermission(role, key);
    return this;
  }

  canAccess(userId, resource, action) { return this.can(userId, `${resource}:${action}`); }

  // Middleware-style check
  authorize(permission) {
    return (userId) => {
      if (!this.can(userId, permission)) throw new Error(`Unauthorized: ${userId} lacks ${permission}`);
      return true;
    };
  }
}
