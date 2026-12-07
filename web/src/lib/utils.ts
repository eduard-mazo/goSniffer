import { type ClassValue, clsx } from 'clsx'
import { twMerge } from 'tailwind-merge'

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs))
}

/** Copia profunda de datos de los ajustes. structuredClone no copia los proxies reactivos de Vue. */
export function clone<T>(v: T): T {
  return JSON.parse(JSON.stringify(v)) as T
}
