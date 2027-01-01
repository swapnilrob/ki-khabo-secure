import { useState } from "react";
import { deletePost, updatePost, apiError } from "../../api/community";
import { useAuth } from "../../context/AuthContext";
import { mediaUrl } from "../../utils/media";
import SocialBar from "./SocialBar";
import "./Post.css";

/**
 * Body of a community post: text, picture, like/comment bar and — for the
 * author — edit and delete buttons.
 */
export default function PostCard({ post, onDeleted }) {
  const { user } = useAuth();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [edited, setEdited] = useState(null); // { text, editedAt } after saving
  const [draft, setDraft] = useState(null); // text being edited, null = not editing
  const mine = user && String(user.id) === String(post.user?.id);

  const { text, editedAt } = edited || post;

  const save = async () => {
    setBusy(true);
    setError("");
    try {
      const { post: saved } = await updatePost(post.id, draft.trim());
      setEdited(saved);
      setDraft(null);
    } catch (err) {
      setError(apiError(err, "Could not save the post"));
    } finally {
      setBusy(false);
    }
  };

  const remove = async () => {
    if (!window.confirm("Delete this post? Its likes and comments go too.")) return;
    setBusy(true);
    try {
      await deletePost(post.id);
      onDeleted?.(post.id);
    } catch (err) {
      setError(apiError(err, "Could not delete the post"));
      setBusy(false);
    }
  };

  return (
    <div className="kk-post">
      {draft === null ? (
        text && <p className="kk-post__text">{text}</p>
      ) : (
        <div className="kk-post__editor">
          <textarea className="kk-input kk-composer__text" rows={3} maxLength={1000} value={draft} onChange={(e) => setDraft(e.target.value)} aria-label="Edit post" />
          <div className="kk-post__actions">
            <button className="kk-btn kk-btn--primary kk-btn--sm" onClick={save} disabled={busy || (!draft.trim() && !post.imageUrl)}>
              {busy ? "Saving…" : "Save"}
            </button>
            <button className="kk-btn kk-btn--ghost kk-btn--sm" onClick={() => { setDraft(null); setError(""); }} disabled={busy}>Cancel</button>
          </div>
        </div>
      )}
      {editedAt && draft === null && <p className="kk-post__edited">Edited</p>}
      {post.imageUrl && (
        <a href={mediaUrl(post.imageUrl)} target="_blank" rel="noreferrer" className="kk-post__image">
          <img src={mediaUrl(post.imageUrl)} alt={text ? text.slice(0, 80) : "Post picture"} loading="lazy" />
        </a>
      )}
      <SocialBar targetType="post" targetId={post.id} likeCount={post.likeCount} commentCount={post.commentCount} likedByMe={post.likedByMe} />
      {mine && onDeleted && draft === null && (
        <div className="kk-post__actions">
          <button className="kk-btn kk-btn--ghost kk-btn--sm" onClick={() => { setDraft(text || ""); setError(""); }} disabled={busy}>Edit post</button>
          <button className="kk-btn kk-btn--ghost kk-btn--sm" onClick={remove} disabled={busy}>Delete post</button>
        </div>
      )}
      {error && <div className="kk-error">{error}</div>}
    </div>
  );
}
