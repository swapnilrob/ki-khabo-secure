// The login itself is in HttpOnly cookies, which page scripts can't read, so
// malicious code in the page can't steal it. This flag holds no secret. It
// only says whether it is worth asking the server who is logged in.
const FLAG = "kk_signed_in";

export const isSignedIn = () => {
  try {
    return localStorage.getItem(FLAG) === "1";
  } catch {
    return false;
  }
};

export const setSignedIn = (value) => {
  try {
    if (value) localStorage.setItem(FLAG, "1");
    else localStorage.removeItem(FLAG);
    localStorage.removeItem("kk_token"); // where the token used to be kept
  } catch {
    // Storage blocked: the login still works, until the page is reloaded
  }
};
