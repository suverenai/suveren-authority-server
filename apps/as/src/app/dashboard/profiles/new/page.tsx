import { CreateProfileForm } from './CreateProfileForm';

export default function NewProfilePage() {
  return (
    <>
      <div className="page-header">
        <h1>Create Community Profile</h1>
        <p>Define a new agent execution profile. Once published, it cannot be edited.</p>
      </div>
      <CreateProfileForm />
    </>
  );
}
