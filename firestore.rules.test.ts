/**
 * Security Rule Verification Suite for LewalPulse
 * Mirrors the Dirty Dozen adversarial cases documented in security_spec.md.
 */

export interface AdversarialCase {
  id: number;
  name: string;
  targetPath: string;
  operation: 'get' | 'list' | 'create' | 'update' | 'delete';
  expectedOutcome: 'PERMISSION_DENIED';
  reason: string;
}

export const DIRTY_DOZEN_CASES: AdversarialCase[] = [
  {
    id: 1,
    name: 'Self-Role Escalation on Create',
    targetPath: 'users/emp1',
    operation: 'create',
    expectedOutcome: 'PERMISSION_DENIED',
    reason: 'system/bootstrap exists and caller is not Super Admin.',
  },
  {
    id: 2,
    name: 'Self-Role Escalation on Update',
    targetPath: 'users/emp1',
    operation: 'update',
    expectedOutcome: 'PERMISSION_DENIED',
    reason: 'Owner affectedKeys only allows name, email, avatarColor.',
  },
  {
    id: 3,
    name: 'PII Harvesting Across Users',
    targetPath: 'users/admin2',
    operation: 'get',
    expectedOutcome: 'PERMISSION_DENIED',
    reason: 'users/{uid} get requires isOwner(uid) or isSuperAdmin().',
  },
  {
    id: 4,
    name: 'Shadow Field Injection',
    targetPath: 'projects/proj_1',
    operation: 'create',
    expectedOutcome: 'PERMISSION_DENIED',
    reason: 'isValidProject enforces keys().hasOnly([...]).',
  },
  {
    id: 5,
    name: 'Orphaned Task Creation',
    targetPath: 'tasks/task_orphan',
    operation: 'create',
    expectedOutcome: 'PERMISSION_DENIED',
    reason: 'tasks create checks exists(/projects/$(incoming().projectId)).',
  },
  {
    id: 6,
    name: 'Unassigned Task Snooping',
    targetPath: 'tasks/task_1',
    operation: 'get',
    expectedOutcome: 'PERMISSION_DENIED',
    reason: 'Requires isSuperAdmin() or uid in resource.data.assigneeIds.',
  },
  {
    id: 7,
    name: 'Unauthorized Task Reassignment',
    targetPath: 'tasks/task_1',
    operation: 'update',
    expectedOutcome: 'PERMISSION_DENIED',
    reason: 'Tier 2 affectedKeys restricts assignees to progress, status, completedAt, updatedAt.',
  },
  {
    id: 8,
    name: 'Terminal State Bypass',
    targetPath: 'tasks/task_completed',
    operation: 'update',
    expectedOutcome: 'PERMISSION_DENIED',
    reason: 'Assignee updates rejected when existing().status == "completed".',
  },
  {
    id: 9,
    name: 'Impersonated Progress Log',
    targetPath: 'tasks/task_1/updates/u1',
    operation: 'create',
    expectedOutcome: 'PERMISSION_DENIED',
    reason: 'isValidTaskUpdate enforces data.authorId == request.auth.uid.',
  },
  {
    id: 10,
    name: 'Unauthorized Admin Report',
    targetPath: 'tasks/task_1/updates/u2',
    operation: 'create',
    expectedOutcome: 'PERMISSION_DENIED',
    reason: 'admin_report requires userDoc().role in ["admin", "super_admin"].',
  },
  {
    id: 11,
    name: 'Notification Snooping',
    targetPath: 'notifications/notif_admin',
    operation: 'get',
    expectedOutcome: 'PERMISSION_DENIED',
    reason: 'Notifications strictly scoped to recipientId == request.auth.uid.',
  },
  {
    id: 12,
    name: 'Client Timestamp Forgery & ID Poisoning',
    targetPath: 'tasks/task_1/updates/invalid_long_id',
    operation: 'create',
    expectedOutcome: 'PERMISSION_DENIED',
    reason: 'isValidId enforces <= 128 chars and createdAt == request.time.',
  },
];
