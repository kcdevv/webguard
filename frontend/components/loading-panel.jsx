"use client";

export function LoadingPanel({ label = "Loading..." }) {
  return (
    <div className="panel panel-soft loading-panel">
      <div className="spinner" />
      <p>{label}</p>
    </div>
  );
}
