try {
  const storedTheme = window.localStorage.getItem("crucible.theme");
  if (storedTheme === "dark" || storedTheme === "light") {
    document.documentElement.dataset.theme = storedTheme;
  }
} catch (error) {
  console.warn("Theme preference could not be read.", error);
}
