import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { RBAC } from '../src/index.js';

function setup() {
  const rbac = new RBAC();
  rbac.addRole('viewer', ['read']);
  rbac.addRole('editor', ['read', 'write']);
  rbac.addRole('admin', ['read', 'write', 'delete', 'manage-users']);
  rbac.inherit('editor', 'viewer');
  rbac.inherit('admin', 'editor');
  return rbac;
}

describe('Roles', () => {
  it('should add roles with permissions', () => {
    const rbac = setup();
    assert.ok(rbac.getRolePermissions('viewer').has('read'));
  });
  it('should inherit permissions', () => {
    const rbac = setup();
    const editorPerms = rbac.getRolePermissions('editor');
    assert.ok(editorPerms.has('read')); // inherited from viewer
    assert.ok(editorPerms.has('write')); // own
  });
  it('should deep inherit', () => {
    const rbac = setup();
    const adminPerms = rbac.getRolePermissions('admin');
    assert.ok(adminPerms.has('read')); // from viewer → editor → admin
    assert.ok(adminPerms.has('write'));
    assert.ok(adminPerms.has('delete'));
    assert.ok(adminPerms.has('manage-users'));
  });
});

describe('Users', () => {
  it('should assign roles', () => {
    const rbac = setup();
    rbac.assignRole('alice', 'admin');
    assert.deepEqual(rbac.getUserRoles('alice'), ['admin']);
  });
  it('should check permissions', () => {
    const rbac = setup();
    rbac.assignRole('alice', 'admin');
    rbac.assignRole('bob', 'viewer');
    assert.ok(rbac.can('alice', 'delete'));
    assert.ok(!rbac.can('bob', 'delete'));
    assert.ok(rbac.can('bob', 'read'));
  });
  it('should combine multiple roles', () => {
    const rbac = new RBAC();
    rbac.addRole('writer', ['write']);
    rbac.addRole('reader', ['read']);
    rbac.assignRole('user1', 'writer');
    rbac.assignRole('user1', 'reader');
    assert.ok(rbac.can('user1', 'read'));
    assert.ok(rbac.can('user1', 'write'));
  });
  it('should remove roles', () => {
    const rbac = setup();
    rbac.assignRole('alice', 'admin');
    rbac.removeRole('alice', 'admin');
    assert.ok(!rbac.can('alice', 'delete'));
  });
});

describe('Resource-based', () => {
  it('should grant and check resource access', () => {
    const rbac = new RBAC();
    rbac.addRole('author');
    rbac.grant('author', 'posts', 'create');
    rbac.grant('author', 'posts', 'read');
    rbac.assignRole('alice', 'author');
    assert.ok(rbac.canAccess('alice', 'posts', 'create'));
    assert.ok(rbac.canAccess('alice', 'posts', 'read'));
    assert.ok(!rbac.canAccess('alice', 'posts', 'delete'));
  });
});

describe('Authorize', () => {
  it('should create middleware check', () => {
    const rbac = setup();
    rbac.assignRole('alice', 'admin');
    rbac.assignRole('bob', 'viewer');
    const checkDelete = rbac.authorize('delete');
    assert.ok(checkDelete('alice'));
    assert.throws(() => checkDelete('bob'));
  });
});

describe('Unknown user', () => {
  it('should return false for unknown user', () => {
    const rbac = setup();
    assert.ok(!rbac.can('nobody', 'read'));
  });
});

describe('Add/remove permissions', () => {
  it('should add permission to existing role', () => {
    const rbac = setup();
    rbac.addPermission('viewer', 'comment');
    assert.ok(rbac.getRolePermissions('viewer').has('comment'));
  });
  it('should remove permission', () => {
    const rbac = setup();
    rbac.removePermission('viewer', 'read');
    assert.ok(!rbac.getRolePermissions('viewer').has('read'));
  });
});
