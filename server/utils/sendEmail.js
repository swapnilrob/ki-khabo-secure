import nodemailer from "nodemailer";

let transporter = null;

const getTransporter = () => {
  if (!transporter) {
    transporter = nodemailer.createTransport({
      host: "smtp.gmail.com",
      port: 587,
      secure: false,
      auth: {
        user: process.env.EMAIL_USER,
        pass: process.env.EMAIL_PASS,
      },
      // Certificate checks stay ON (turning them off lets anyone on the
      // network read the Gmail password). Only for a local machine whose
      // antivirus/proxy re-signs TLS, set EMAIL_TLS_INSECURE=true in .env.
      tls: { rejectUnauthorized: process.env.EMAIL_TLS_INSECURE !== "true" },
      family: 4,
    });
  }
  return transporter;
};

// "rahim@gmail.com" → "ra***@gmail.com": logs shouldn't hold what the
// database encrypts
export const maskEmail = (email) => String(email).replace(/^(.{0,2}).*(@.*)$/, "$1***$2");

const sendEmail = async ({ to, subject, html }) => {
  if (!process.env.EMAIL_USER || !process.env.EMAIL_PASS) {
    console.log("[EMAIL SKIP] No email credentials configured");
    return null;
  }

  try {
    const info = await getTransporter().sendMail({
      from: '"Ki Khabo" <' + process.env.EMAIL_USER + ">",
      to,
      subject,
      html,
    });
    console.log("[EMAIL SENT]", maskEmail(to), subject, info.messageId);
    return info;
  } catch (err) {
    console.error("[EMAIL FAIL]", maskEmail(to), subject, err.message);
    return null;
  }
};

export default sendEmail;