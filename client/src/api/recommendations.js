import api from "./axios";

// Personalized recommendations. `params` may include { mealTime, maxPrice, limit }.
// axios sends the login cookie automatically (route is protected).
export const fetchRecommendations = (params) =>
  api.get("/recommendations", { params }).then((r) => r.data);