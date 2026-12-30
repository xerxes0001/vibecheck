res.cookie("cookie_a", "value", { httpOnly: false });
res.cookie("cookie_b", "value", { secure: false });
res.cookie("cookie_c", "value", { sameSite: "none", secure: true });
res.cookie("cookie_d", "value", { sameSite: "none" });
