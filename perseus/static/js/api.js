// The one way the page talks to its backend: JSON over fetch. With a body the request is a POST and carries the
// X-Perseus header, which the backend demands of it: a page of another site cannot send that header unasked.
export async function api(path, body) {
  const r = await fetch(
    path,
    body
      ? {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-Perseus": "1" },
          body: JSON.stringify(body),
        }
      : {},
  );
  const data = await r.json();
  if (!r.ok) throw new Error(data.error || String(r.status));
  return data;
}
