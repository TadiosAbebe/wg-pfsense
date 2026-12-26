# Run the portal on Coolify

Coolify builds the portal from its Git repository, gives it a domain with HTTPS, and keeps its data between updates. These steps follow Coolify v4; menu names can differ slightly between versions.

## Before you start

- The Coolify server must be able to reach the pfSense web interface. On pfSense, allow the Coolify server's address.
- Point a domain at the Coolify server, for example `wg.example.com`.

## Install

1. In your Coolify project, select **+ New** and choose the repository. For automatic updates, use your own copy (a fork) through the GitHub App; otherwise choose **Public Repository** and paste the address.
2. Set the build strategy to **Compose** (called **Docker Compose** build pack in some versions), and set:
   - **Base Directory:** `/`
   - **Docker Compose Location:** `/docker-compose.coolify.yaml`
3. Save, and let Coolify load the Compose file.
4. Under **Domains**, set the domain of the `portal` service to your own, with `https://` and the port at the end:
   ```
   https://wg.example.com:8080
   ```
   The `:8080` only tells Coolify where to send requests inside the container. People open `https://wg.example.com`. HTTPS is required: over plain HTTP you cannot stay signed in.
5. Under **Environment Variables**, copy the value of `SERVICE_REALBASE64_32_MASTERKEY` to a password manager. This is the master key. Without it, a backup's stored keys cannot be read.
6. Select **Deploy**.
7. Open the runtime logs and find the setup token. Open your domain and create the first owner with it. The token changes at every restart until you do.

Then [connect a firewall](../README.md#connect-a-firewall).

## Settings

| Variable | |
| :--- | :--- |
| `SERVICE_REALBASE64_32_MASTERKEY` | The master key. Coolify makes it once. Do not change it: the portal refuses to start with a different key. |
| `TRUST_PROXY` | Leave it at `uniquelocal`, which believes Coolify's proxy about client addresses. Without it, the audit log shows the proxy's address for everyone. |

Do not add `PUBLIC_URL`. It is not needed here, and a value with `:8080` stops everyone from signing in.

## Update

- **Your own copy:** sync your fork. With **Auto deploy** set to deploy on push (under **Advanced**), Coolify deploys it by itself; otherwise select **Redeploy**.
- **Public repository:** select **Redeploy** to get the newest commit of the branch.

The portal is unavailable for a few seconds while the container is replaced. VPN connections are not affected, because they run on pfSense.

The `portal-data` volume and the master key stay the same. If the new version changes the database, it does so when it starts, and first saves a copy next to it, such as `/data/portal.db.v2.bak`. These copies are not removed for you.

Afterwards, check [After updating the portal](../README.md#after-updating-the-portal) for anything to do on pfSense.

### Go back to an older version

Deploy the older commit. If the database was not changed in between, that is all. If it was, the older version refuses to start and says the database is from a newer version. Then either deploy the newer version again, or put the saved copy back, which loses everything the portal recorded since the update:

1. Stop the application in Coolify.
2. On the server, find the volume with `docker volume ls | grep portal-data`, then run this with its name and the version number of the copy:
   ```
   docker run --rm -v VOLUME_NAME:/data docker.io/library/node:22-slim \
     sh -c 'cd /data && rm -f portal.db-wal portal.db-shm && cp -p portal.db.v2.bak portal.db'
   ```
3. Deploy the older commit.

## Back up

Back up two things, and keep them apart:

1. **The master key**, from step 5 above.
2. **The `portal-data` volume.** Under **Backups**, add a storage backup for it. Choose **Stop containers during archive**, so the database is not copied halfway through a change, and send it to storage outside the server.

Coolify does not restore these archives for you. To restore, stop the application, extract the archive into the volume, make sure the files belong to user 1000, set `SERVICE_REALBASE64_32_MASTERKEY` to the saved key, and deploy.

Deleting the application in Coolify can also delete its volumes. Keep **Permanently delete all volumes** off unless you mean it.

## If something is wrong

| What you see | What to do |
| :--- | :--- |
| Bad gateway, or no available server | Check that the domain in Coolify ends with `:8080`, and that the container is healthy. |
| "This request came from a different address than the portal's own" | Remove `PUBLIC_URL`. |
| You sign in and are immediately signed out | Open the portal with `https://`. |
| "The master key does not match this database" | Set `SERVICE_REALBASE64_32_MASTERKEY` back to the original value. |
| "The firewall did not respond" | Allow the Coolify server's address to reach the pfSense web interface. |
