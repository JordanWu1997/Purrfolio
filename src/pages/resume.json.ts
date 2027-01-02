import type { APIRoute } from 'astro';
import { getCollection } from 'astro:content';
import { SITE } from '../data/site';
import { publishedEntries } from '../lib/publication.js';

const EXPERIENCE_LINKS: Record<number, string> = {
  0: 'https://www.jordankhwu.dev/work/local-llm-rag-agentic/',
  1: 'https://www.jordankhwu.dev/work/video-behavior-vlm/',
  2: 'https://www.jordankhwu.dev/work/lpr-ocr-edge-deployment/',
  3: 'https://www.jordankhwu.dev/work/analytics-and-leadership/',
};

export const GET: APIRoute = async () => {
  const projects = publishedEntries(await getCollection('projects')).sort(
    (a, b) => a.data.order - b.data.order
  );

  const payload = {
    $schema: 'https://raw.githubusercontent.com/jsonresume/resume-schema/v1.0.0/schema.json',
    basics: {
      name: SITE.name,
      label: SITE.resumeRole,
      email: SITE.email,
      url: 'https://www.jordankhwu.dev',
      summary: SITE.resumeSummary,
      location: {
        city: 'New Taipei City',
        countryCode: 'TW',
        address: SITE.location,
      },
      profiles: [
        { network: 'GitHub', username: 'JordanWu1997', url: SITE.github },
        { network: 'LinkedIn', username: 'kuan-hsien-wu', url: SITE.linkedin },
      ],
    },
    work: SITE.resumeExperience.map((item, idx) => {
      const years = item.period.match(/\d{4}/g) || [];
      return {
        name: 'C-LINK (訊力科技股份有限公司)',
        position: item.title,
        url: EXPERIENCE_LINKS[idx] || 'https://www.jordankhwu.dev/work/',
        startDate: years[0] ? `${years[0]}-01` : '2023-01',
        endDate: years[1] ? `${years[1]}-12` : '',
        summary: item.bullets[0] || '',
        highlights: item.bullets,
        keywords: item.domain,
      };
    }),
    education: [
      {
        institution: SITE.resumeEducation.school,
        url: 'https://www.nthu.edu.tw/',
        area: 'Physics & Astrophysics',
        studyType: 'Graduate & Undergraduate Research',
        startDate: '2020-09',
        endDate: '2022-06',
        summary: SITE.resumeEducation.summary,
      },
    ],
    skills: [
      {
        name: 'LLM & Agentic AI',
        keywords: ['Local LLMs', 'RAG', 'VLMs', 'Ollama', 'Agentic Workflows', 'Whisper / STT / TTS'],
      },
      {
        name: 'Computer Vision',
        keywords: ['YOLO', 'YOLO-Pose', 'OWL-ViT', 'YOLOE', 'DINO', 'torchreid', 'OCR / LPR', 'Optical Flow'],
      },
      {
        name: 'Deployment & Infra',
        keywords: ['Python', 'Linux', 'Docker', 'OpenVINO', 'NVIDIA Jetson', 'Git', 'Benchmarking'],
      },
      {
        name: 'Science & Data',
        keywords: ['NumPy', 'Matplotlib', 'Jupyter', 'ALMA Data', 'RADMC-3D', 'Numerical Analysis', 'Mathematical Modeling'],
      },
    ],
    publications: [
      {
        name: 'Protoplanetary Disk Substructure Analysis (ALMA DSHARP) & HD 163296 RADMC-3D Modeling',
        publisher: 'National Tsing Hua University (IOA / ALMA USSP)',
        releaseDate: '2022',
        url: 'https://www.jordankhwu.dev/work/protoplanetary-disk-substructure/',
        summary: 'Interferometric dust-continuum substructure analysis and radiative transfer modeling around young stars.',
      },
      {
        name: 'Multi-Band Photometric YSO Classification & Star Formation Workshops',
        publisher: 'NTHU / ASROC / BISTRO',
        releaseDate: '2022',
        url: 'https://www.jordankhwu.dev/work/young-stellar-object-identifier/',
        summary: 'Multi-wavelength photometric classification of young stellar objects and collaborative workshop studies.',
      },
      {
        name: 'Invited Applied AI & Local LLM Engineering Talks',
        publisher: 'C-LINK Technical Demos',
        releaseDate: '2025',
        url: 'https://www.jordankhwu.dev/work/analytics-and-leadership/',
        summary: 'Talks and demonstrations covering local LLM/RAG architectures, CV+VLM video pipelines, and ISO/IEC 27001 engineering workflows.',
      },
    ],
    projects: projects.map((p) => ({
      name: p.data.title,
      description: p.data.summary,
      highlights: p.data.highlights || [],
      keywords: p.data.tags || [],
      url: `https://www.jordankhwu.dev/work/${p.id}/`,
      ...(p.data.repoUrl ? { repository: p.data.repoUrl } : {}),
      startDate: p.data.period,
    })),
    meta: {
      version: 'v1.0.0',
      canonical: 'https://www.jordankhwu.dev/resume.json',
      lastModified: new Date().toISOString().slice(0, 10),
    },
  };

  return new Response(JSON.stringify(payload, null, 2) + '\n', {
    headers: { 'Content-Type': 'application/json; charset=utf-8' },
  });
};
