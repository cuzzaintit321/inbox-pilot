document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll("form.send-form").forEach((form) => {
    form.addEventListener("submit", (event) => {
      const recipient = form.dataset.recipient || "this recipient";
      if (
        !window.confirm(
          `Send this exact reply to ${recipient}? This action cannot be undone.`
        )
      ) {
        event.preventDefault();
      }
    });
  });
});
