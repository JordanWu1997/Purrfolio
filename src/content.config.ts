import { defineCollection, z } from 'astro:content';
import { glob } from 'astro/loaders';

const projects = defineCollection({
  loader: glob({ pattern: '**/*.md', base: './src/content/projects' }),
  schema: z.object({
    title: z.string(),
    draft: z.boolean().default(false),
    category: z.enum(['applied-ai', 'side-project', 'astrophysics', 'coursework']),
    period: z.string(),
    organization: z.string().optional(),
    summary: z.string(),
    tags: z.array(z.string()).default([]),
    featured: z.boolean().default(false),
    role: z.string().optional(),
    repoUrl: z.string().url().optional(),
    image: z.string().optional(),
    schematic: z.string().optional(),
    schematicDark: z.string().optional(),
    diagram: z.enum(['rag-agent', 'video-vlm', 'edge-ocr', 'alma-disk', 'none']).default('none'),
    highlights: z.array(z.string()).default([]),
    order: z.number().default(50),
    room: z.string().optional(),
    shelf: z.string().optional(),
  }),
});

const notes = defineCollection({
  loader: glob({ pattern: '**/*.md', base: './src/content/notes' }),
  schema: z.object({
    title: z.string(),
    date: z.coerce.date(),
    type: z.enum(['engineering', 'build-log', 'movie', 'book', 'diary']),
    lang: z.enum(['en', 'zh-Hant', 'bilingual']).default('en'),
    summary: z.string(),
    tags: z.array(z.string()).default([]),
    rating: z.number().min(1).max(5).optional(),
    creator: z.string().optional(),
    year: z.number().optional(),
    status: z.enum(['finished', 'reading', 'watching']).optional(),
    author: z.string().optional(),
    authorRole: z.enum(['owner', 'agent']).default('owner'),
    draft: z.boolean().default(false),
    room: z.string().optional(),
    shelf: z.string().optional(),
  }),
});

const cats = defineCollection({
  loader: glob({ pattern: '**/*.md', base: './src/content/cats' }),
  schema: z.object({
    title: z.string(),
    album: z.string(),
    date: z.coerce.date(),
    caption: z.string(),
    image: z.string(),
    catName: z.string().optional(),
    tags: z.array(z.string()).default([]),
    room: z.string().optional(),
    shelf: z.string().optional(),
  }),
});

const sheets = defineCollection({
  loader: glob({ pattern: '**/*.md', base: './src/content/sheets' }),
  schema: z.object({
    title: z.string(),
    composer: z.string(),
    instrument: z.enum(['guitar', 'piano', 'classical', 'other']),
    tuning: z.string().optional(),
    difficulty: z.enum(['beginner', 'intermediate', 'advanced']),
    pages: z.array(z.string()).min(1),
    practiceNotes: z.string().optional(),
    targetBpm: z.number().min(30).max(240).optional(),
    lastPracticed: z.string().optional(),
    referenceUrl: z.string().url().optional(),
    tags: z.array(z.string()).default([]),
    dateAdded: z.coerce.date(),
    room: z.string().optional(),
    shelf: z.string().optional(),
  }),
});

export const collections = { projects, notes, cats, sheets };
