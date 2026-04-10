"use client";

import { createContext, useContext, useEffect, useState } from "react";

import { apiRequest } from "@/lib/api";

const STORAGE_KEY = "webguard-session-token";
const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [token, setToken] = useState(null);
  const [user, setUser] = useState(null);
  const [status, setStatus] = useState("loading");

  useEffect(() => {
    const storedToken = window.localStorage.getItem(STORAGE_KEY);

    if (!storedToken) {
      setStatus("guest");
      return;
    }

    let cancelled = false;

    async function hydrateSession() {
      try {
        const response = await apiRequest("/api/auth/me", { token: storedToken });
        if (cancelled) return;

        setToken(storedToken);
        setUser(response.user);
        setStatus("authenticated");
      } catch {
        if (cancelled) return;

        window.localStorage.removeItem(STORAGE_KEY);
        setToken(null);
        setUser(null);
        setStatus("guest");
      }
    }

    hydrateSession();

    return () => {
      cancelled = true;
    };
  }, []);

  const setSession = (nextToken, nextUser) => {
    if (nextToken) {
      window.localStorage.setItem(STORAGE_KEY, nextToken);
      setToken(nextToken);
      setUser(nextUser);
      setStatus("authenticated");
      return;
    }

    window.localStorage.removeItem(STORAGE_KEY);
    setToken(null);
    setUser(null);
    setStatus("guest");
  };

  const login = async credentials => {
    const response = await apiRequest("/api/auth/login", {
      method: "POST",
      body: credentials,
    });

    setSession(response.token, response.user);
    return response;
  };

  const register = async payload => {
    const response = await apiRequest("/api/auth/register", {
      method: "POST",
      body: payload,
    });

    setSession(response.token, response.user);
    return response;
  };

  const logout = () => {
    setSession(null, null);
  };

  const refreshUser = async currentToken => {
    const activeToken = currentToken || token;
    if (!activeToken) return null;

    const response = await apiRequest("/api/auth/me", { token: activeToken });
    setUser(response.user);
    setStatus("authenticated");
    return response.user;
  };

  const value = {
    token,
    user,
    status,
    isAuthenticated: status === "authenticated",
    login,
    register,
    logout,
    refreshUser,
  };

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth() {
  const context = useContext(AuthContext);

  if (!context) {
    throw new Error("useAuth must be used within an AuthProvider.");
  }

  return context;
}
