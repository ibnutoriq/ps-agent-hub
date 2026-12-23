self.addEventListener("install", () => {
  self.skipWaiting();
});

self.addEventListener("activate", (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener("push", (event) => {
  let payload = {
    title: "PS Agent Hub",
    body: "New agent decision waiting for review",
    tag: "ps-agent-hub",
    url: "/",
    request_id: null,
    urgent: false,
  };

  if (event.data) {
    try {
      const parsed = event.data.json();
      if (parsed && typeof parsed === "object") {
        payload = {
          title: typeof parsed.title === "string" && parsed.title ? parsed.title : payload.title,
          body: typeof parsed.body === "string" ? parsed.body : payload.body,
          tag: typeof parsed.tag === "string" && parsed.tag ? parsed.tag : payload.tag,
          url: typeof parsed.url === "string" && parsed.url ? parsed.url : payload.url,
          request_id: typeof parsed.request_id === "string" ? parsed.request_id : null,
          urgent: Boolean(parsed.urgent),
        };
      }
    } catch (_err) {
      const fallbackText = event.data.text();
      if (fallbackText) {
        payload.body = fallbackText;
      }
    }
  }

  const options = {
    body: payload.body,
    tag: payload.tag,
    icon: "/icon.svg",
    badge: "/icon.svg",
    renotify: payload.urgent,
    requireInteraction: payload.urgent,
    data: {
      url: payload.url,
      request_id: payload.request_id,
    },
  };

  event.waitUntil(self.registration.showNotification(payload.title, options));
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  const notifData = (event.notification && event.notification.data) || {};
  const targetUrl = typeof notifData.url === "string" && notifData.url ? notifData.url : "/";
  const requestId = typeof notifData.request_id === "string" ? notifData.request_id : null;

  event.waitUntil(
    self.clients.matchAll({ type: "window", includeUncontrolled: true }).then((windowClients) => {
      for (const client of windowClients) {
        if ("focus" in client) {
          if (requestId) {
            client.postMessage({ type: "focus_decision", request_id: requestId });
          }
          if ("navigate" in client && targetUrl !== "/") {
            return client.navigate(targetUrl).then(() => client.focus()).catch(() => client.focus());
          }
          return client.focus();
        }
      }
      if (self.clients.openWindow) {
        return self.clients.openWindow(targetUrl);
      }
      return undefined;
    })
  );
});
