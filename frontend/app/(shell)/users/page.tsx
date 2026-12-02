"use client";

import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Loader2, ShieldCheck, ShieldOff, Trash2, UserCog, UserPlus, X } from "lucide-react";
import {
  createUser,
  deleteUser,
  fetchCurrentUser,
  fetchUsers,
  updateUserActive,
  updateUserRole,
  type AdminUser,
} from "@/lib/api";

const ROLE_LABELS: Record<string, string> = {
  administrator: "Administrator",
  security_analyst: "Security Analyst",
  viewer: "Viewer",
};

const ROLE_STYLES: Record<string, string> = {
  administrator: "bg-severity-critical/15 text-severity-critical",
  security_analyst: "bg-primary/15 text-primary-light",
  viewer: "bg-slate-500/15 text-slate-400",
};

export default function UsersPage() {
  const queryClient = useQueryClient();
  const [showAddForm, setShowAddForm] = useState(false);
  const [message, setMessage] = useState<string | null>(null);

  const { data: currentUser } = useQuery({ queryKey: ["me"], queryFn: fetchCurrentUser });
  const { data: users, isLoading } = useQuery({ queryKey: ["users"], queryFn: fetchUsers });

  const isAdmin = currentUser?.role === "administrator";

  const roleMutation = useMutation({
    mutationFn: ({ id, role }: { id: string; role: string }) => updateUserRole(id, role),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["users"] }),
  });

  const activeMutation = useMutation({
    mutationFn: ({ id, is_active }: { id: string; is_active: boolean }) => updateUserActive(id, is_active),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["users"] }),
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => deleteUser(id),
    onSuccess: () => {
      setMessage(null);
      queryClient.invalidateQueries({ queryKey: ["users"] });
    },
    onError: (err: any) => setMessage(err?.response?.data?.detail || "Failed to delete user"),
  });

  function handleDelete(user: AdminUser) {
    if (confirm(`Delete ${user.username}? This cannot be undone.`)) {
      deleteMutation.mutate(user.id);
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-slate-100">Users</h1>
          <p className="text-sm text-slate-500">
            {isAdmin
              ? "Manage team members, roles, and account status."
              : "Team members with access to LogSHIELD. Only administrators can make changes."}
          </p>
        </div>
        {isAdmin && (
          <button
            onClick={() => setShowAddForm(true)}
            className="flex items-center gap-2 rounded-lg bg-primary px-4 py-2 text-sm font-medium text-white hover:bg-primary-dark"
          >
            <UserPlus className="h-4 w-4" /> Add User
          </button>
        )}
      </div>

      {message && (
        <div className="glass-panel border-severity-critical/30 px-4 py-3 text-sm text-severity-critical">
          {message}
        </div>
      )}

      <div className="glass-panel overflow-hidden">
        <table className="w-full text-left text-sm">
          <thead className="border-b border-border bg-surfaceLight/50 text-xs uppercase text-slate-500">
            <tr>
              <th className="px-4 py-3">User</th>
              <th className="px-4 py-3">Email</th>
              <th className="px-4 py-3">Role</th>
              <th className="px-4 py-3">Status</th>
              <th className="px-4 py-3">Joined</th>
              {isAdmin && <th className="px-4 py-3">Actions</th>}
            </tr>
          </thead>
          <tbody>
            {isLoading && (
              <tr>
                <td colSpan={6} className="px-4 py-8 text-center text-slate-500">
                  Loading users...
                </td>
              </tr>
            )}
            {users?.map((u: AdminUser) => {
              const isSelf = u.id === currentUser?.id;
              return (
                <tr key={u.id} className="border-b border-border/50 text-slate-300">
                  <td className="px-4 py-3">
                    <div className="flex items-center gap-2">
                      <div className="flex h-8 w-8 items-center justify-center rounded-full bg-surfaceLight text-xs font-semibold text-slate-300">
                        {(u.full_name || u.username).slice(0, 2).toUpperCase()}
                      </div>
                      <div>
                        <p className="font-medium text-slate-200">{u.full_name || u.username}</p>
                        <p className="text-xs text-slate-500">@{u.username}{isSelf && " (you)"}</p>
                      </div>
                    </div>
                  </td>
                  <td className="px-4 py-3 text-xs text-slate-400">{u.email}</td>
                  <td className="px-4 py-3">
                    {isAdmin ? (
                      <select
                        value={u.role}
                        onChange={(e) => roleMutation.mutate({ id: u.id, role: e.target.value })}
                        disabled={isSelf}
                        className="rounded-lg border border-border bg-surfaceLight px-2 py-1 text-xs text-slate-300 disabled:opacity-50"
                      >
                        <option value="administrator">Administrator</option>
                        <option value="security_analyst">Security Analyst</option>
                        <option value="viewer">Viewer</option>
                      </select>
                    ) : (
                      <span className={`severity-badge ${ROLE_STYLES[u.role]}`}>{ROLE_LABELS[u.role]}</span>
                    )}
                  </td>
                  <td className="px-4 py-3">
                    <span
                      className={`severity-badge ${
                        u.is_active ? "bg-severity-low/15 text-severity-low" : "bg-slate-500/15 text-slate-400"
                      }`}
                    >
                      {u.is_active ? "Active" : "Disabled"}
                    </span>
                  </td>
                  <td className="px-4 py-3 text-xs text-slate-500">
                    {new Date(u.created_at).toLocaleDateString()}
                  </td>
                  {isAdmin && (
                    <td className="px-4 py-3">
                      <div className="flex items-center gap-2">
                        <button
                          onClick={() => activeMutation.mutate({ id: u.id, is_active: !u.is_active })}
                          disabled={isSelf}
                          className="flex items-center gap-1.5 rounded-lg border border-border bg-surfaceLight px-3 py-1.5 text-xs text-slate-300 hover:bg-surface disabled:opacity-50"
                          title={isSelf ? "You cannot deactivate your own account" : undefined}
                        >
                          {u.is_active ? (
                            <>
                              <ShieldOff className="h-3.5 w-3.5" /> Deactivate
                            </>
                          ) : (
                            <>
                              <ShieldCheck className="h-3.5 w-3.5" /> Activate
                            </>
                          )}
                        </button>
                        <button
                          onClick={() => handleDelete(u)}
                          disabled={isSelf || deleteMutation.isPending}
                          className="rounded-lg p-1.5 text-slate-500 hover:bg-surfaceLight hover:text-severity-critical disabled:opacity-30"
                          title={isSelf ? "You cannot delete your own account" : "Delete user"}
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </div>
                    </td>
                  )}
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>

      {!isAdmin && (
        <div className="glass-panel flex items-center gap-3 p-4 text-xs text-slate-400">
          <UserCog className="h-4 w-4 shrink-0 text-primary" />
          You're viewing this page as a {currentUser ? ROLE_LABELS[currentUser.role] : "..."}. Contact
          an administrator to change roles or account status.
        </div>
      )}

      {showAddForm && (
        <AddUserForm
          onClose={() => setShowAddForm(false)}
          onCreated={() => queryClient.invalidateQueries({ queryKey: ["users"] })}
        />
      )}
    </div>
  );
}

function AddUserForm({ onClose, onCreated }: { onClose: () => void; onCreated: () => void }) {
  const [form, setForm] = useState({
    email: "",
    username: "",
    password: "",
    full_name: "",
    role: "viewer",
  });
  const [error, setError] = useState<string | null>(null);

  const createMutation = useMutation({
    mutationFn: () => createUser(form),
    onSuccess: () => {
      onCreated();
      onClose();
    },
    onError: (err: any) => setError(err?.response?.data?.detail || "Failed to create user"),
  });

  function update(field: string, value: string) {
    setForm((prev) => ({ ...prev, [field]: value }));
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-sm">
      <div className="glass-panel w-full max-w-md p-6">
        <div className="mb-4 flex items-center justify-between">
          <h2 className="text-lg font-semibold text-slate-100">Add User</h2>
          <button onClick={onClose} className="text-slate-400 hover:text-slate-100">
            <X className="h-5 w-5" />
          </button>
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            setError(null);
            createMutation.mutate();
          }}
          className="space-y-3"
        >
          <div>
            <label className="mb-1 block text-xs text-slate-400">Full Name</label>
            <input
              value={form.full_name}
              onChange={(e) => update("full_name", e.target.value)}
              className="w-full rounded-lg border border-border bg-surfaceLight px-3 py-2 text-sm text-slate-100 focus:border-primary focus:outline-none"
            />
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="mb-1 block text-xs text-slate-400">Username *</label>
              <input
                required
                value={form.username}
                onChange={(e) => update("username", e.target.value)}
                className="w-full rounded-lg border border-border bg-surfaceLight px-3 py-2 text-sm text-slate-100 focus:border-primary focus:outline-none"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs text-slate-400">Email *</label>
              <input
                required
                type="email"
                value={form.email}
                onChange={(e) => update("email", e.target.value)}
                className="w-full rounded-lg border border-border bg-surfaceLight px-3 py-2 text-sm text-slate-100 focus:border-primary focus:outline-none"
              />
            </div>
          </div>
          <div>
            <label className="mb-1 block text-xs text-slate-400">Password * (min 8 characters)</label>
            <input
              required
              minLength={8}
              type="password"
              value={form.password}
              onChange={(e) => update("password", e.target.value)}
              className="w-full rounded-lg border border-border bg-surfaceLight px-3 py-2 text-sm text-slate-100 focus:border-primary focus:outline-none"
            />
          </div>
          <div>
            <label className="mb-1 block text-xs text-slate-400">Role</label>
            <select
              value={form.role}
              onChange={(e) => update("role", e.target.value)}
              className="w-full rounded-lg border border-border bg-surfaceLight px-3 py-2 text-sm text-slate-300 focus:outline-none"
            >
              <option value="viewer">Viewer</option>
              <option value="security_analyst">Security Analyst</option>
              <option value="administrator">Administrator</option>
            </select>
          </div>

          {error && <p className="text-xs text-severity-critical">{error}</p>}

          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg border border-border px-4 py-2 text-sm text-slate-300 hover:bg-surfaceLight"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={createMutation.isPending}
              className="flex items-center gap-2 rounded-lg bg-primary px-4 py-2 text-sm font-medium text-white hover:bg-primary-dark disabled:opacity-60"
            >
              {createMutation.isPending && <Loader2 className="h-4 w-4 animate-spin" />}
              Create User
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
