# LewalPulse — Firestore Security Specification

## 1. Master Source of Truth & Data Invariants
- **Identity & RBAC (`users/{uid}`)**: Only a Super Admin (`role == 'super_admin'` and `isActive == true`) can create new staff accounts (`admin` or `employee`) or modify `role`, `isActive`, or `department`. Initial bootstrap is guarded by `system/bootstrap` so only one Super Admin can self-bootstrap on an empty database using an atomic batch (`existsAfter(/databases/$(database)/documents/system/bootstrap)`).
- **PII Isolation (`users/{uid}` vs `team_directory/{uid}`)**: Email addresses live strictly in `users/{uid}` and are readable only by the profile owner or Super Admin. Non-PII teammate metadata (`name`, `role`, `department`, `avatarColor`, `isActive`) is mirrored in `team_directory/{uid}` for active staff.
- **Projects (`projects/{projectId}`)**: Only Super Admins can create, edit, or delete projects. Active staff can read projects.
- **Tasks (`tasks/{taskId}`)**: A task must reference an existing `projects/{projectId}` on creation. Only Super Admins can create, delete, or reassign tasks. Assigned staff (`request.auth.uid in resource.data.assigneeIds`) can read/list their own tasks and update only `progress`, `status`, `completedAt`, and `updatedAt` while the task is not terminally completed.
- **Task Updates (`tasks/{taskId}/updates/{updateId}`)**: Master Gate fetches parent `tasks/{taskId}` to verify membership. `authorId` must equal `request.auth.uid`. Only `admin` or `super_admin` can submit `type == 'admin_report'`. Entries are append-only (`update, delete: if false`).
- **Notifications (`notifications/{notificationId}`)**: Strictly readable, updatable (`isRead` only), and deletable by `resource.data.recipientId == request.auth.uid`.

## 2. The "Dirty Dozen" Adversarial Payloads (Must Return PERMISSION_DENIED)
1. **Self-Role Escalation (Create)**: Unbootstrapped employee attempts `create` on `/users/emp1` with `role: 'super_admin'` after `system/bootstrap` already exists.
2. **Self-Role Escalation (Update)**: Active employee attempts `update` on `/users/emp1` modifying `role: 'super_admin'` or `isActive: true`.
3. **PII Harvesting (Get/List)**: Active employee attempts `get` or `list` on `/users/admin2` to read another user's `email`.
4. **Shadow Field Injection**: Super Admin attempts `create` on `/projects/p1` with an extra shadow field `isVerified: true`.
5. **Orphaned Task Creation**: Super Admin attempts `create` on `/tasks/t1` with a non-existent `projectId: 'non_existent_999'`.
6. **Unassigned Task Snooping**: Employee `emp2` (not in `assigneeIds`) attempts `get` or `list` on `/tasks/t1`.
7. **Unauthorized Task Reassignment**: Assigned employee `emp1` attempts `update` on `/tasks/t1` modifying `assigneeIds` or `title` or `deadline`.
8. **Terminal State Bypass**: Assigned employee `emp1` attempts `update` on a `completed` task `/tasks/t_done` to revert `progress: 50`.
9. **Impersonated Progress Log**: Employee `emp1` attempts `create` on `/tasks/t1/updates/u1` with `authorId: 'super_admin_1'`.
10. **Unauthorized Admin Report**: Employee `emp1` attempts `create` on `/tasks/t1/updates/u2` with `type: 'admin_report'`.
11. **Notification Snooping**: User `emp1` attempts `get` or `list` on `/notifications` belonging to `recipientId: 'super_admin_1'`.
12. **Client Timestamp Forgery & ID Poisoning**: User attempts `create` on `/tasks/t1/updates/${'x'.repeat(200)}` with forged `createdAt` not equal to `request.time`.
