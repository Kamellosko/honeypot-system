#pragma once
struct hp_store;
int hp_send_pending(struct hp_store *store, const char *ip, unsigned short port);
/* Wczytuje wspolny sekret z pliku (jedna linia, 16-256 znakow drukowalnych bez spacji). Od tej pory kazdy raport idzie
   z naglowkiem "Authorization: Bearer <sekret>". 0 = ok, -1 = plik nieczytelny albo sekret zly. Wolac przed wysylka. */
int hp_set_token_file(const char *path);
