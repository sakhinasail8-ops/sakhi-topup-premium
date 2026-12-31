import * as Location from "expo-location";
import * as TaskManager from "expo-task-manager";
import { api } from "./api";
import { LOCATION_PATH, LOCATION_SECONDS } from "./config";

const TASK = "kirim-lokasi";

TaskManager.defineTask(TASK, async ({ data, error }) => {
  const last = error || !data ? null : data.locations[data.locations.length - 1];
  if (!last) {
    return;
  }
  await api(LOCATION_PATH, {
    lat: last.coords.latitude,
    lng: last.coords.longitude,
    accuracy: last.coords.accuracy,
    time: last.timestamp
  }).catch(() => {});
});

export function locationActive() {
  return Location.hasStartedLocationUpdatesAsync(TASK).catch(() => false);
}

export async function startLocation() {
  const front = await Location.requestForegroundPermissionsAsync();
  if (!front.granted) {
    throw new Error("Izin lokasi ditolak. Nyalakan di Pengaturan HP.");
  }
  const back = await Location.requestBackgroundPermissionsAsync();
  if (!back.granted) {
    throw new Error("Pilih Izinkan sepanjang waktu supaya lokasi tetap terkirim.");
  }
  await Location.startLocationUpdatesAsync(TASK, {
    accuracy: Location.Accuracy.High,
    timeInterval: LOCATION_SECONDS * 1000,
    distanceInterval: 0,
    pausesUpdatesAutomatically: false,
    showsBackgroundLocationIndicator: true,
    foregroundService: {
      notificationTitle: "Lokasi aktif",
      notificationBody: "Lokasi kamu sedang dikirim."
    }
  });
}

export async function stopLocation() {
  if (await locationActive()) {
    await Location.stopLocationUpdatesAsync(TASK);
  }
}
